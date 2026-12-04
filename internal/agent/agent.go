// Package agent is the node agent. One runs on every node of a workload
// cluster, connects out to the hub and records evidence from the pods of its
// node. Any agent also answers the hub's questions about its cluster.
package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	"asservat.local/asservat/internal/api"
	"asservat.local/asservat/internal/holes"
)

type Agent struct {
	// Version is what this agent runs, which it tells the hub when it connects.
	Version string
	HubURL  string
	Token   string
	Node    string
	Kube    kubernetes.Interface
	HTTP    *http.Client
	// Scratch holds a core file until it is uploaded, and the symbols that
	// gdb fetched from debuginfod servers.
	Scratch string
	// DebuginfodURLs are the debuginfod servers, separated by spaces, that
	// gdb asks for the symbols of stripped programs; empty for none.
	DebuginfodURLs string
	// Proc is the node's /proc.
	Proc string
	// Pod is the name of the agent's own pod, whose processes it finds
	// differently than those of other pods; empty if unknown.
	Pod string
	// Cores is the spool of the node's core handler; empty without it.
	Cores CoreSpool
	// coreWait is coreWaitsForCrash, or what a test sets.
	coreWait time.Duration

	mu sync.Mutex
	// connected is closed when the stream to the hub is open again, and
	// then made anew: what waits for the hub waits for it.
	connected chan struct{}
	running   map[string]task // capture ID + pod -> the running task
	// draining says that this agent is going and begins nothing new; idle
	// is closed when the last of its tasks has ended.
	draining bool
	idle     chan struct{}
	watching map[string]context.CancelFunc // watch ID -> cancel
	// pods is the Kubernetes watch of this node's pods, which all watches
	// share, and how many of them use it.
	pods struct {
		informer cache.SharedInformer
		stop     context.CancelFunc
		users    int
	}
	// Packet buffers of watched pods by watch ID + pod, and the packets set
	// aside at a crash, by trigger ID, until the hub's task for it arrives.
	rings     map[string]*ring
	snapshots map[string][]byte
	// sampler takes the CPU profiles of pods.
	sampler sampler
	// kept holds the profiles that watches keep running, by watch ID, pod
	// and kind of recording.
	kept map[string]*kept
	// traces holds the system calls that watches keep tracing, by watch ID
	// and pod.
	traces map[string]*lines
	// calls holds the system calls set aside at a crash, by trigger ID,
	// until the hub's task for it arrives.
	calls map[string]setAside
}

// Run keeps the stream to the hub open until ctx ends, reconnecting with a
// growing delay after a failure.
func (a *Agent) Run(ctx context.Context) {
	// Under the lock: an agent that is told to stop while it starts drains meanwhile.
	a.mu.Lock()
	a.running, a.watching, a.connected = map[string]task{}, map[string]context.CancelFunc{}, make(chan struct{})
	a.rings, a.snapshots, a.kept, a.traces = map[string]*ring{}, map[string][]byte{}, map[string]*kept{}, map[string]*lines{}
	a.calls = map[string]setAside{}
	a.mu.Unlock()
	delay, before := time.Second, false
	for ctx.Err() == nil {
		started := time.Now()
		connected, err := a.stream(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > time.Minute {
			delay = time.Second
		}
		slog.Warn(whyNotConnected(err, connected, before, a.HubURL), "error", err, "again in", delay)
		before = before || connected
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
		delay = nextDelay(delay)
	}
}

// nextDelay is how long an agent waits after the delay before, when the hub
// was still away. It grows to five seconds and no further: a hub that
// restarts, as in every upgrade, is away for some seconds, and until its
// agents are back it answers every request for their cluster with "no agent
// of this cluster is connected". With 30 seconds, as before, that lasted
// half a minute longer than the restart. What a try costs a node is one
// connection that is refused.
func nextDelay(delay time.Duration) time.Duration {
	return min(2*delay, 5*time.Second)
}

func (a *Agent) request(ctx context.Context, method, path string, body io.Reader, cancelOnRefusal context.CancelFunc, headers ...string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, a.HubURL+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.Token)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := a.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 1<<10))
		if cancelOnRefusal != nil {
			// HTTP/2 response Close can wait for the request writer, which
			// may be waiting for the next packet or log line from the node.
			cancelOnRefusal()
		}
		res.Body.Close()
		err := fmt.Errorf("%s %s: %s %s", method, path, res.Status, bytes.TrimSpace(msg))
		// A proxy in front of a hub that is away says 502 to 504. Everything
		// else is the hub's own answer, also its 500: it is there and said so.
		switch res.StatusCode {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return nil, err
		}
		return nil, refused{err, res.StatusCode}
	}
	return res, nil
}

func (a *Agent) post(ctx context.Context, path string, v any) error {
	b, _ := json.Marshal(v)
	res, err := a.request(ctx, http.MethodPost, path, bytes.NewReader(b), nil)
	if err != nil {
		return err
	}
	return res.Body.Close()
}

// refused is the hub's own answer that a request failed, which the hub's
// coming back does not change.
type refused struct {
	error
	status int // the HTTP status it was refused with
}

// gone tells the hub's answer for a task whose capture is there no more or
// has ended (404), as one that was deleted or cancelled while it ran.
func gone(err error) bool {
	var no refused
	return errors.As(err, &no) && no.status == http.StatusNotFound
}

// reconnected tells what waits for the hub that the stream to it is open.
func (a *Agent) reconnected() {
	a.mu.Lock()
	close(a.connected)
	a.connected = make(chan struct{})
	a.mu.Unlock()
}

// report tells the hub how a task ended. A hub that is away, as it is
// while it is upgraded, is told when the agent's stream to it is back: the
// stream's reconnection is the event, so nothing asks at intervals. What
// the hub refuses, as the result of a capture that it has deleted, is not
// told again.
func (a *Agent) report(ctx context.Context, id string, status api.TaskStatus) {
	for {
		a.mu.Lock()
		back := a.connected
		a.mu.Unlock()
		err := a.post(ctx, "/agent/captures/"+id+"/status", status)
		var no refused
		if err == nil || errors.As(err, &no) || ctx.Err() != nil {
			switch {
			case err == nil:
			case gone(err):
				// Deleted or cancelled meanwhile: nobody waits for this report, and nothing is wrong.
				slog.Info("the capture is gone; its task's result is not wanted", "capture", id, "pod", status.Pod)
			default:
				slog.Warn("task status", "capture", id, "pod", status.Pod, "error", err)
			}
			return
		}
		slog.Warn("task status not reported; waiting for the hub", "capture", id, "pod", status.Pod, "error", err)
		select {
		case <-back:
		case <-ctx.Done():
			return
		}
	}
}

// stream holds the agent's connection to the hub until it ends, and says
// whether it was open at all.
func (a *Agent) stream(ctx context.Context) (connected bool, err error) {
	res, err := a.request(ctx, http.MethodGet, "/agent/stream?node="+url.QueryEscape(a.Node)+"&version="+url.QueryEscape(a.Version), nil, nil)
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	slog.Info("connected to the hub", "node", a.Node)
	a.reconnected()
	lines := bufio.NewReader(res.Body)
	for {
		line, err := lines.ReadBytes('\n')
		if err != nil {
			return true, err
		}
		var c api.Command
		if err := json.Unmarshal(line, &c); err != nil {
			return true, err
		}
		a.handle(ctx, c)
	}
}

// whyNotConnected says in an agent's log why it is not connected to the hub,
// and what to do where that is the operator's to mend: whoever joins a
// cluster reads this log when its nodes do not appear at the hub.
//
// before says that this agent was connected earlier: a hub that it reached
// then and does not reach now is more likely away, as while it restarts,
// than at another address.
func whyNotConnected(err error, connected, before bool, hubURL string) string {
	var no refused
	switch {
	case connected:
		return "the connection to the hub ended"
	case errors.As(err, &no) && no.status == http.StatusUnauthorized:
		return "the hub does not know this agent's join token: it has to be the token of a cluster in the hub's values (hub.clusters), and agent.token here"
	case errors.As(err, &no):
		// Something answered, and not as a hub lets an agent in: another
		// server at this address, or a hub that failed.
		return "what answers at " + hubURL + " does not take this agent: check that agent.hubURL is the hub's own address; the error says what it answered"
	case err != nil && (strings.Contains(err.Error(), "x509") || strings.Contains(err.Error(), "certificate")):
		return "the hub's certificate at " + hubURL + " is not trusted here: if it is not publicly trusted, set agent.caCert to its CA certificate"
	case before:
		return "the hub does not answer at " + hubURL + ": it may be restarting"
	default:
		return "the hub cannot be reached at " + hubURL + ": check agent.hubURL and what lies between this cluster and the hub"
	}
}

// handle acts on one command of the hub.
func (a *Agent) handle(ctx context.Context, c api.Command) {
	switch c.Type {
	case "sync":
		// Stop what is no longer open (cancelled or deleted while the
		// stream was down), then start what was missed.
		open := map[string]bool{}
		for _, t := range c.Tasks {
			open[t.ID+"/"+t.Task.Pod] = true
		}
		a.mu.Lock()
		for key, t := range a.running {
			if !open[key] {
				t.cancel()
			}
		}
		a.mu.Unlock()
		for _, t := range c.Tasks {
			a.start(ctx, t.ID, *t.Task)
		}
		a.setWatches(ctx, c.Watches)
	case "watches":
		a.setWatches(ctx, c.Watches)
	case "query":
		go func() {
			r := a.answer(ctx, *c.Query)
			if err := a.post(ctx, "/agent/replies/"+c.ID, r); err != nil {
				slog.Error("reply", "error", err)
			}
		}()
	case "task":
		a.start(ctx, c.ID, *c.Task)
	case "stop", "cancel":
		a.mu.Lock()
		for key, t := range a.running {
			if !strings.HasPrefix(key, c.ID+"/") {
				continue
			}
			if c.Type == "stop" {
				t.stop()
			} else {
				t.cancel()
			}
		}
		a.mu.Unlock()
	}
}

// task is a capture of one pod while it runs. cancel abandons it; stop ends
// its time frame, so that what runs over time finishes with what it has.
type task struct{ cancel, stop context.CancelFunc }

// progress is the state of a task's recordings. Each change wakes the
// task's reporter, which sends the whole state to the hub.
type progress struct {
	mu      sync.Mutex
	states  []api.RecordingStatus
	changed chan struct{}
}

func newProgress(r api.CaptureRequest) *progress {
	p := &progress{changed: make(chan struct{}, 1)}
	for _, rec := range r.Recordings {
		p.states = append(p.states, api.RecordingStatus{Kind: rec.Kind, State: api.StateWaiting})
	}
	return p
}

func (p *progress) set(kind, state, message string) {
	p.mu.Lock()
	for i := range p.states {
		if p.states[i].Kind == kind {
			p.states[i].State, p.states[i].Message = state, message
		}
	}
	p.mu.Unlock()
	select {
	case p.changed <- struct{}{}:
	default: // a report is already due and will carry this change
	}
}

func (p *progress) snapshot() []api.RecordingStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.states)
}

// start runs one task in the background. The hub sends a node's open tasks
// again after a reconnect: one that is running here is not started twice,
// and one that had started before this agent did is reported as lost.
func (a *Agent) start(ctx context.Context, id string, t api.TaskAssignment) {
	key, agent := id+"/"+t.Pod, ctx
	a.mu.Lock()
	if _, ok := a.running[key]; ok || a.draining {
		// Running here already, or this agent is going: the hub sends the
		// task again to the agent that follows it.
		a.mu.Unlock()
		return
	}
	if t.Started {
		a.mu.Unlock()
		lost := api.TaskStatus{Pod: t.Pod, State: api.StateFailed, Message: "the node agent restarted during the capture, or its result did not reach the hub"}
		go func() {
			if err := a.post(ctx, "/agent/captures/"+id+"/status", lost); err != nil {
				slog.Warn("task status", "capture", id, "pod", t.Pod, "error", err)
			}
		}()
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	frame, stop := context.WithCancel(ctx)
	if t.Stopped {
		stop() // stopped while this agent was away: nothing runs over time
	}
	a.running[key] = task{cancel, stop}
	a.mu.Unlock()
	go func() {
		defer func() {
			cancel()
			a.ended(key)
		}()
		report := newProgress(t.Request)
		status := api.TaskStatus{Pod: t.Pod, State: api.StateRunning, Recordings: report.snapshot()}
		err := a.post(ctx, "/agent/captures/"+id+"/status", status)
		if err != nil {
			slog.Error("task not started", "capture", id, "pod", t.Pod, "error", err)
			return
		}
		// The reporter tells the hub how the recordings get on, one report
		// at a time, until the capture ends.
		captured, reported := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(reported)
			for {
				select {
				case <-captured:
					return
				case <-report.changed:
					running := api.TaskStatus{Pod: t.Pod, State: api.StateRunning, Recordings: report.snapshot()}
					if err := a.post(ctx, "/agent/captures/"+id+"/status", running); err != nil && ctx.Err() == nil {
						slog.Warn("task progress", "capture", id, "pod", t.Pod, "error", err)
					}
				}
			}
		}()
		// A task with a recording that failed still completes, and says so.
		status.State = api.StateCompleted
		status.Message, err = a.capture(ctx, frame, id, t, report)
		close(captured)
		<-reported
		if status.Recordings = report.snapshot(); err != nil {
			status.State, status.Message = api.StateFailed, err.Error()
		}
		// A cancelled task still reports; the hub ignores it if the capture
		// ended. The task counts as running here until the hub knows how it
		// ended, so that a hub that comes back does not take it for lost.
		a.report(agent, id, status)
	}()
}

// ended takes a task off those that run here, and tells an agent that waits
// for them to go when it was the last.
func (a *Agent) ended(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.running, key)
	if a.idle != nil && len(a.running) == 0 {
		close(a.idle)
		a.idle = nil
	}
}

// going reports whether this agent was told to stop and is letting its tasks finish.
func (a *Agent) going() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.draining
}

// Drain is what an agent does that is told to stop, as every upgrade tells
// each of them: it ends the time frames of the captures that run on its
// node, as a user's stop does, so that they finish with what they have,
// begins nothing new, and returns when they have sent their files and
// reported, or after wait. Without it the recordings ended with the agent
// and their captures failed without a file. The wait is the one timer
// here, and runs only while the agent goes.
func (a *Agent) Drain(wait time.Duration) {
	a.mu.Lock()
	a.draining = true
	for _, t := range a.running {
		t.stop()
	}
	idle := make(chan struct{})
	if len(a.running) == 0 {
		close(idle)
	} else {
		a.idle = idle
	}
	a.mu.Unlock()
	select {
	case <-idle:
	case <-time.After(wait):
		slog.Warn("the agent goes while captures on its node have not ended")
	}
}

// upload streams one file of a capture to the hub.
//
// A file that rests on the node, as a core does, is sent again from its
// beginning when the hub was away, once the agent's stream to it is back:
// a crashed process leaves its core once. What a running tool writes
// cannot be read again, and its upload fails with the hub.
func (a *Agent) upload(ctx context.Context, id, pod, name string, r io.Reader) error {
	file, rests := r.(io.Seeker)
	if rests {
		// A tool's stdout is an *os.File too, but a pipe cannot rewind.
		_, err := file.Seek(0, io.SeekCurrent)
		rests = err == nil
	}
	var cancel context.CancelFunc
	if !rests {
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
	}
	for {
		a.mu.Lock()
		back := a.connected
		a.mu.Unlock()
		// A core that is mostly holes is sent without them (see the
		// package holes): read as it is, it would be zeros for all the
		// memory its process mapped and never touched.
		body, headers := r, []string(nil)
		var packed io.ReadCloser
		if core, is := r.(*os.File); rests && is && holes.Sparse(core) {
			packed = holes.Pack(core)
			body, headers = packed, []string{"Asservat-Holes", "1"}
		}
		res, err := a.request(ctx, http.MethodPut, "/agent/captures/"+id+"/artifacts/"+url.PathEscape(pod)+"/"+url.PathEscape(name), &full{r: body}, cancel, headers...)
		if packed != nil {
			packed.Close()
		}
		if err == nil {
			return res.Body.Close()
		}
		var no refused
		if !rests || errors.As(err, &no) || ctx.Err() != nil {
			return err
		}
		slog.Warn("file not uploaded; waiting for the hub", "capture", id, "pod", pod, "name", name, "error", err)
		select {
		case <-back:
		case <-ctx.Done():
			return err
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return err
		}
	}
}

// full reads from r until the caller's buffer is full or r ends. A tool
// writes its output in small pieces, a line or a packet at a time, and the
// HTTP client sends each piece it reads as a chunk with a write to the
// network of its own: tens of thousands per second for a busy trace. The
// hub has no use for a piece before the file is complete, so the pieces
// are gathered.
type full struct {
	r   io.Reader
	err error
}

func (f *full) Read(p []byte) (int, error) {
	// io.ReadFull returns ErrUnexpectedEOF both for a clean short final
	// buffer and for an interrupted source. Keep the source's own error.
	var n int
	for n < len(p) && f.err == nil {
		var read int
		read, f.err = f.r.Read(p[n:])
		n += read
	}
	if n > 0 {
		return n, nil
	}
	return 0, f.err
}
