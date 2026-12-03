package hub

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"asservat.local/asservat/internal/api"
	"asservat.local/asservat/internal/coredesc"
	"asservat.local/asservat/internal/holes"
)

var errNoAgent = errors.New("no agent of this cluster is connected")

// A query that found all node queues full can be picked up by any writer
// in the cluster. The writer identifies its connection before sending it.
type waitingQuery struct {
	command  api.Command
	accepted chan (<-chan struct{})
}

type agentStream struct {
	commands chan api.Command
	waiting  chan waitingQuery // shared by all connected writers of this cluster
	done     chan struct{}
	version  string
}

// agents tracks the connected node agents. Each holds one outbound stream on
// which the hub pushes commands.
type agents struct {
	mu      sync.Mutex
	streams map[string]map[string]agentStream // cluster -> node -> stream
	replies map[string]chan api.Reply         // cluster + query ID -> waiting caller
	// Number reads before querying PostgreSQL. Under mu, watchSent tracks
	// the most recent successful refresh delivered to each cluster.
	watchRead atomic.Uint64
	watchSent map[string]uint64
	// clusters names the clusters of the installation, where it has any:
	// one that is asked about and is none of them is told so.
	clusters []string
}

func newAgents() *agents {
	return &agents{
		streams:   map[string]map[string]agentStream{},
		replies:   map[string]chan api.Reply{},
		watchSent: map[string]uint64{},
	}
}

func (a *agents) openStream(cluster, node, version string) agentStream {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.streams[cluster] == nil {
		a.streams[cluster] = map[string]agentStream{}
	}
	if old := a.streams[cluster][node].commands; old != nil {
		removeStream(a.streams[cluster], node)
	}
	ch := make(chan api.Command, 64)
	stream := agentStream{commands: ch, done: make(chan struct{}), version: version}
	for _, peer := range a.streams[cluster] {
		stream.waiting = peer.waiting
		break
	}
	if stream.waiting == nil {
		stream.waiting = make(chan waitingQuery)
	}
	a.streams[cluster][node] = stream
	return stream
}

func (a *agents) disconnect(cluster, node string, ch chan api.Command) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.streams[cluster][node].commands == ch {
		removeStream(a.streams[cluster], node)
	}
}

// removeStream wakes both the stream writer and queries waiting for a reply.
func removeStream(streams map[string]agentStream, node string) {
	stream := streams[node]
	close(stream.done)
	close(stream.commands)
	delete(streams, node)
}

// nodesAndVersions reports both parts of the cluster listing from the same connections.
func (a *agents) nodesAndVersions(cluster string) ([]string, map[string]string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	streams := a.streams[cluster]
	versions := make(map[string]string, len(streams))
	for node, stream := range streams {
		versions[node] = stream.version
	}
	return nodeNames(streams), versions
}

// connectedCount reads the number of open streams without collecting their node names.
func (a *agents) connectedCount(cluster string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.streams[cluster])
}

func (a *agents) nodes(cluster string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return nodeNames(a.streams[cluster])
}

func nodeNames(streams map[string]agentStream) []string {
	out := make([]string, 0, len(streams))
	for node := range streams {
		out = append(out, node)
	}
	slices.Sort(out)
	return out
}

// connectedNodes snapshots the paired cluster and node names used during shutdown.
func (a *agents) connectedNodes() (clusters, nodes []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for cluster, streams := range a.streams {
		for node := range streams {
			clusters = append(clusters, cluster)
			nodes = append(nodes, node)
		}
	}
	return clusters, nodes
}

// send pushes a command to one node's agent and reports whether it is
// connected. A stream that does not drain is closed: its agent reconnects
// and learns the node's open tasks from the sync.
func (a *agents) send(cluster, node string, c api.Command) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return sendToNode(a.streams[cluster], node, c) != nil
}

// broadcastWatches sends a snapshot unless a later read has already been sent.
func (a *agents) broadcastWatches(cluster string, read uint64, list []api.Watch) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if read <= a.watchSent[cluster] {
		return
	}
	a.watchSent[cluster] = read
	c := api.Command{Type: "watches", Watches: list}
	streams := a.streams[cluster]
	for node := range streams {
		sendToNode(streams, node, c)
	}
}

// sendToNode enqueues a command while the caller holds the agents lock.
func sendToNode(streams map[string]agentStream, node string, c api.Command) <-chan struct{} {
	ch := streams[node].commands
	if ch == nil {
		return nil
	}
	select {
	case ch <- c:
		return streams[node].done
	default:
		removeStream(streams, node)
		return nil
	}
}

// query asks the agent of a node, or with an empty node any connected agent
// of the cluster, and waits for its reply or the end of ctx.
func (a *agents) query(ctx context.Context, cluster, node string, q api.Query) (api.Reply, error) {
	// A cluster that is not there has no agent connected either, and saying that sends its caller to look for agents.
	if len(a.clusters) > 0 && !slices.Contains(a.clusters, cluster) {
		return api.Reply{}, errStatus{http.StatusNotFound, fmt.Sprintf("there is no cluster %q: the clusters are %s", cluster, strings.Join(a.clusters, ", "))}
	}
	for ctx.Err() == nil {
		r, err := a.queryOnce(ctx, cluster, node, q)
		if err != errStreamClosed {
			return r, err
		}
		if node != "" {
			return api.Reply{}, errNoAgent
		}
	}
	return api.Reply{}, errQueryTimeout
}

var errStreamClosed = errors.New("agent query stream closed")
var errQueryTimeout = errStatus{http.StatusGatewayTimeout, "the cluster's agent did not answer"}

func (a *agents) queryOnce(ctx context.Context, cluster, node string, q api.Query) (api.Reply, error) {
	id := uuid.NewString()
	wait := make(chan api.Reply, 1)
	key := cluster + "/" + id
	command := api.Command{Type: "query", ID: id, Query: &q}
	a.mu.Lock()
	streams := a.streams[cluster]
	var done <-chan struct{}
	var pending chan waitingQuery
	if node != "" {
		done = sendToNode(streams, node, command)
	} else {
		// A burst of cluster queries can fill a healthy stream. Try every
		// connected node before waiting for one to drain.
		for _, stream := range streams {
			done = stream.done
			select {
			case stream.commands <- command:
				pending = nil
			default:
				pending = stream.waiting
			}
			if pending == nil {
				break
			}
		}
	}
	// Only wait for queue space when the caller supplied a deadline, as
	// the approvals list does. Other callers can retry a busy cluster.
	if _, bounded := ctx.Deadline(); pending != nil && !bounded {
		a.mu.Unlock()
		return api.Reply{}, errNoAgent
	}
	if done != nil {
		a.replies[key] = wait
	}
	a.mu.Unlock()
	if done == nil {
		return api.Reply{}, errNoAgent
	}
	defer func() {
		a.mu.Lock()
		delete(a.replies, key)
		a.mu.Unlock()
	}()
	if pending != nil {
		q := waitingQuery{command: command, accepted: make(chan (<-chan struct{}), 1)}
		select {
		case pending <- q:
			done = <-q.accepted
		case <-done:
			return api.Reply{}, errStreamClosed
		case <-ctx.Done():
			return api.Reply{}, errQueryTimeout
		}
	}
	var r api.Reply
	select {
	case r = <-wait:
	case <-done:
		// Prefer a reply delivered before the stream closed.
		select {
		case r = <-wait:
		default:
			return api.Reply{}, errStreamClosed
		}
	case <-ctx.Done():
		return api.Reply{}, errQueryTimeout
	}
	if r.Error != "" {
		return r, errStatus{http.StatusBadGateway, r.Error}
	}
	return r, nil
}

// answer delivers a reply from an agent of the cluster that was asked.
func (a *agents) answer(cluster, id string, r api.Reply) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ch := a.replies[cluster+"/"+id]; ch != nil {
		select {
		case ch <- r:
		default:
		}
	}
}

// agentStream is a node agent's long-lived connection: the hub writes one
// JSON command per line. The first is a sync with the node's open tasks
// (those approved while the agent was away and those it had started) and
// the cluster's watches.
func (h *Hub) agentStream(w http.ResponseWriter, r *http.Request, cluster string) error {
	node := r.URL.Query().Get("node")
	if node == "" {
		return errStatus{http.StatusBadRequest, "node is required"}
	}
	// Register first, so that a task dispatched from now on is not missed;
	// one that is also in the sync is started once by the agent.
	stream := h.agents.openStream(cluster, node, r.URL.Query().Get("version"))
	// The consoles are told when an agent comes and when it goes: a watch
	// of its cluster says there whether anything watches.
	h.hint(agentHint)
	defer func() {
		h.agents.disconnect(cluster, node, stream.commands)
		h.hint(agentHint)
	}()
	open, err := h.Store.OpenTasks(r.Context(), cluster, node)
	if err != nil {
		return err
	}
	watches, err := h.Store.ActiveWatches(r.Context(), cluster)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	rc := http.NewResponseController(w)
	enc := json.NewEncoder(w)
	if enc.Encode(api.Command{Type: "sync", Tasks: open, Watches: watches}) != nil {
		return nil
	}
	rc.Flush()
	// Like an event stream, the commands' stream writes a line at every
	// beat while it has nothing to say: a command that asks for nothing.
	beat := time.NewTicker(h.StreamBeat)
	defer beat.Stop()
	for {
		var c api.Command
		select {
		case <-r.Context().Done():
			return nil
		case cmd, ok := <-stream.commands:
			if !ok {
				return nil
			}
			c = cmd
		case q := <-stream.waiting:
			q.accepted <- stream.done
			c = q.command
		case <-beat.C:
			c = api.Command{Type: "beat"}
		}
		if enc.Encode(c) != nil {
			return nil
		}
		rc.Flush()
	}
}

func (h *Hub) agentReply(w http.ResponseWriter, r *http.Request, cluster string) error {
	var in api.Reply
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return errStatus{http.StatusBadRequest, "invalid JSON"}
	}
	h.agents.answer(cluster, r.PathValue("id"), in)
	return nil
}

// agentCapture returns the capture that an agent of the cluster reports on
// for a pod, with its request and its state alone, and whether the pod is
// one of its tasks (see Store.TaskOf).
func (h *Hub) agentCapture(ctx context.Context, cluster, id, pod string) (reported, error) {
	if uuid.Validate(id) != nil {
		return reported{}, ErrNotFound
	}
	c, err := h.Store.TaskOf(ctx, id, pod)
	if err == nil && c.Request.Cluster != cluster {
		err = ErrNotFound
	}
	return c, err
}

func (h *Hub) agentStatus(w http.ResponseWriter, r *http.Request, cluster string) error {
	var in api.TaskStatus
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !slices.Contains([]string{api.StateRunning, api.StateCompleted, api.StateFailed}, in.State) {
		return errStatus{http.StatusBadRequest, "invalid status"}
	}
	c, err := h.agentCapture(r.Context(), cluster, r.PathValue("id"), in.Pod)
	if err != nil {
		return err
	}
	// A recording's kind and state are shown as they are: they are of the
	// capture and of the states there are, whoever holds the join token.
	for _, rec := range in.Recordings {
		if c.Request.Recording(rec.Kind) == nil || !slices.Contains([]string{api.StateWaiting, api.StateRunning, api.StateCompleted, api.StateFailed}, rec.State) {
			return errStatus{http.StatusBadRequest, "invalid status of a recording"}
		}
	}
	if err := h.Store.SetTask(r.Context(), c.ID, in); err != nil {
		return err
	}
	h.notify(c.ID)
	return nil
}

// agentUpload stores one file of a running capture. The body is encrypted
// while it streams to the blob store.
func (h *Hub) agentUpload(w http.ResponseWriter, r *http.Request, cluster string) error {
	h.uploading(1)
	defer h.uploading(-1)
	// HTTP/1 otherwise drains the body before sending a refusal. A live
	// recording may produce nothing more until the agent gets that reply.
	if r.ProtoMajor == 1 {
		http.NewResponseController(w).EnableFullDuplex()
	}
	// A file is "<pod>/<file>" of one of the capture's pods.
	pod, file, _ := strings.Cut(r.PathValue("name"), "/")
	c, err := h.agentCapture(r.Context(), cluster, r.PathValue("id"), pod)
	if err != nil {
		return err
	}
	if c.State != api.StateQueued && c.State != api.StateRunning {
		return errStatus{http.StatusConflict, "the capture has ended"}
	}
	if file == "" || strings.Contains(file, "/") || !c.Task {
		return errStatus{http.StatusBadRequest, "the file name must be <pod>/<file> of a pod of the capture"}
	}
	// A core that is mostly holes comes packed, and is kept so.
	packed := r.Header.Get("Asservat-Holes") != ""
	if packed && (api.ViewerOf(file) != "core" || strings.HasSuffix(file, coredesc.Suffix)) {
		return errStatus{http.StatusBadRequest, "only a core dump is sent without its holes"}
	}
	a, err := h.kept(r.Context(), r.PathValue("name"), r.Body, packed)
	if err != nil {
		return err
	}
	added, err := h.Store.AddArtifact(r.Context(), c.ID, a)
	if err != nil || !added {
		h.Blobs.Delete(context.WithoutCancel(r.Context()), a.Blob)
		if err != nil {
			return err
		}
		// A retry after a lost reply can find its first upload already indexed.
		existing, err := h.Store.Artifact(r.Context(), c.ID, a.Name)
		if errors.Is(err, ErrNotFound) {
			return errStatus{http.StatusConflict, "the capture has ended"}
		}
		if err != nil {
			return err
		}
		if existing.SHA256 != a.SHA256 || existing.Size != a.Size {
			return errStatus{http.StatusConflict, "the capture already has a different file with that name"}
		}
		return nil
	}
	h.notify(c.ID)
	// The program's files come last of a core: with them here, the hub adds
	// what the agent left of the description to it.
	if core, is := strings.CutSuffix(a.Name, coredesc.FilesSuffix); is {
		go h.complete(context.WithoutCancel(r.Context()), c.ID, core)
	}
	return nil
}

// complete adds to a core's description what its agent left to the hub.
// The cores that agents send are completed one after the other: each is
// decrypted into the work directory, which a capture of many pods would
// otherwise fill with all of its cores at once.
func (h *Hub) complete(ctx context.Context, capture, core string) {
	h.completing.Lock()
	defer h.completing.Unlock()
	if result := <-h.renew(ctx, User{}, capture, core); result.err != nil {
		slog.Error("core's description not completed", "capture", capture, "name", core, "error", result.err)
	}
}

// keep stores a file's content encrypted with a key of its own and returns
// what to record of it.
func (h *Hub) keep(ctx context.Context, name string, content io.Reader) (storedArtifact, error) {
	return h.kept(ctx, name, content, false)
}

// kept is keep for content that may be packed (see the package holes).
// Packed content is stored as it comes; its size and checksum are those
// of the file it unpacks to, which the hub reads off it as it passes,
// and content that does not unpack is not kept.
func (h *Hub) kept(ctx context.Context, name string, content io.Reader, packed bool) (storedArtifact, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return storedArtifact{}, err
	}
	wrapped, err := wrapKey(h.MasterKey, key)
	if err != nil {
		return storedArtifact{}, err
	}
	blob := uuid.NewString()
	sum := sha256.New()
	body := &countingReader{r: io.TeeReader(content, sum)}
	sealed, err := encrypted(body, key)
	if err != nil {
		return storedArtifact{}, err
	}
	// What is stored of packed content is the content; what is counted
	// and summed is the file, unpacked beside it as it passes.
	var passing *io.PipeWriter
	var unpacked chan error
	size := int64(0)
	if packed {
		var beside *io.PipeReader
		beside, passing = io.Pipe()
		body.r = io.TeeReader(content, passing)
		unpacked = make(chan error, 1)
		go func() {
			n, err := holes.Unpack(sum, beside)
			size = n
			beside.CloseWithError(err) // content that does not unpack ends the storing
			unpacked <- err
		}()
	}
	err = h.Blobs.Put(ctx, blob, sealed)
	if packed {
		// Encryption may stop on a storage write before it reaches the
		// end of the input. Finish validation in either case, preserving
		// a read error such as a truncated transfer for the unpacker.
		passing.CloseWithError(body.err)
		if e := <-unpacked; e != nil && (err == nil || body.err != nil) {
			h.Blobs.Delete(context.WithoutCancel(ctx), blob)
			return storedArtifact{}, errStatus{http.StatusBadRequest, e.Error()}
		}
	} else {
		size = body.n
	}
	if err != nil {
		h.Blobs.Delete(context.WithoutCancel(ctx), blob)
		if ctx.Err() != nil {
			return storedArtifact{}, fmt.Errorf("store artifact: %w", err)
		}
		if errors.Is(body.err, io.ErrUnexpectedEOF) {
			return storedArtifact{}, errStatus{http.StatusBadRequest, "the file upload ended before it was complete"}
		}
		// The store's own words, which name hosts and buckets, are for the
		// hub's log; who recorded is told what it was that failed.
		slog.Error("the evidence store did not take a file", "name", name, "error", err)
		return storedArtifact{}, errStoreFailed
	}
	kept := storedArtifact{Artifact: api.Artifact{Name: name, Size: size, SHA256: hex.EncodeToString(sum.Sum(nil))}, Blob: blob, Key: wrapped, Packed: packed}
	if packed {
		kept.Stored = body.n
	}
	return kept, nil
}

// errStoreFailed answers an upload that the evidence store did not take:
// a volume that is full, a bucket that is not there or refuses the hub. It
// is 507 and none of 502, 503 and 504: those an agent takes for a hub that
// is away, and keeps a core to send it again when the hub is back, which
// here it is already.
var errStoreFailed = errStatus{http.StatusInsufficientStorage, "the hub could not store the file: its evidence store did not take it (the hub's log says why)"}

type countingReader struct {
	r   io.Reader
	n   int64
	err error
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	c.err = err
	return n, err
}
