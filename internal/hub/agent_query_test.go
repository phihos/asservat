package hub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"asservat.local/asservat/internal/api"
)

// connect exposes the command stream to tests that stand in for the agent.
func (a *agents) connect(cluster, node, version string) chan api.Command {
	return a.openStream(cluster, node, version).commands
}

func TestQueryRoutesWithinItsClusterAndNode(t *testing.T) {
	a := newAgents()
	full := a.connect("edge", "busy", "")
	for range cap(full) {
		full <- api.Command{Type: "beat"}
	}
	ready := a.connect("edge", "ready", "")
	other := a.connect("another", "busy", "")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() {
		select {
		case cmd := <-ready:
			a.answer("edge", cmd.ID, api.Reply{Allowed: true})
		case <-ctx.Done():
		}
	}()
	q := api.Query{Op: "review"}
	if _, err := a.query(ctx, "edge", "busy", q); err != errNoAgent {
		t.Fatalf("query to busy node returned %v", err)
	}
	if reply, err := a.query(ctx, "edge", "", q); err != nil || !reply.Allowed {
		t.Fatalf("cluster query returned %+v, %v", reply, err)
	}
	if len(other) != 0 {
		t.Fatal("query reached another cluster")
	}
}

func TestQueryFinishesWhenItsAgentStreamCloses(t *testing.T) {
	for _, destination := range []string{"", "old"} {
		t.Run("node="+destination, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			a := newAgents()
			old := a.connect("edge", "old", "")
			result := make(chan error, 1)
			go func() {
				reply, err := a.query(ctx, "edge", destination, api.Query{Op: "review"})
				if destination == "" && err == nil && !reply.Allowed {
					t.Error("cluster query lost its reply")
				}
				result <- err
			}()
			var original api.Command
			select {
			case original = <-old:
			case <-ctx.Done():
				t.Fatal("query did not reach its selected stream")
			}
			next := a.connect("edge", "next", "")
			a.disconnect("edge", "old", old)
			if destination == "" {
				select {
				case retry := <-next:
					if retry.ID == original.ID || retry.Query == nil || retry.Query.Op != "review" {
						t.Fatal("retried query", retry)
					}
					a.answer("edge", original.ID, api.Reply{Error: "stale"})
					a.answer("edge", retry.ID, api.Reply{Allowed: true})
				case <-ctx.Done():
					t.Fatal("cluster query waited for the disconnected agent")
				}
			}
			select {
			case err := <-result:
				if destination == "" && err != nil || destination != "" && err != errNoAgent {
					t.Fatalf("destination %q returned %v", destination, err)
				}
			case <-ctx.Done():
				t.Fatal("query waited for the disconnected agent")
			}
		})
	}
}

func TestBroadcastReachesOnlyConnectedNodesInCluster(t *testing.T) {
	a := newAgents()
	first := a.connect("east", "a", "")
	second := a.connect("east", "b", "")
	other := a.connect("west", "a", "")
	busy := a.connect("east", "busy", "")
	for range cap(busy) {
		busy <- api.Command{Type: "beat"}
	}
	a.broadcastWatches("east", a.watchRead.Add(1), []api.Watch{{ID: "scheduled"}})
	for _, ch := range []chan api.Command{first, second} {
		select {
		case received := <-ch:
			if received.Type != "watches" || len(received.Watches) != 1 || received.Watches[0].ID != "scheduled" {
				t.Fatal("received", received)
			}
		default:
			t.Fatal("connected node missed its update")
		}
	}
	if len(other) != 0 || a.connectedCount("east") != 2 {
		t.Fatal("broadcast reached another cluster or kept the full stream")
	}
}

func TestClusterQueryDoesNotDisconnectBusyAgent(t *testing.T) {
	a := newAgents()
	ch := a.connect("east", "node", "")
	for range cap(ch) {
		ch <- api.Command{Type: "beat"}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := a.query(ctx, "east", "", api.Query{Op: "approves"}); err != errQueryTimeout {
		t.Fatalf("waiting for a full queue: %v", err)
	}
	if a.connectedCount("east") != 1 {
		t.Fatal("an approval query disconnected the busy agent")
	}
	for range cap(ch) {
		if cmd := <-ch; cmd.Type != "beat" {
			t.Fatalf("expired query replaced a queued command: %+v", cmd)
		}
	}
	ctx, cancel = context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	go func() {
		select {
		case cmd := <-ch:
			a.answer("east", cmd.ID, api.Reply{Allowed: true})
		case <-ctx.Done():
		}
	}()
	if r, err := a.query(ctx, "east", "", api.Query{Op: "approves"}); err != nil || !r.Allowed {
		t.Fatalf("query after the queue drained: %+v, %v", r, err)
	}
}

// signalWait lets the test bring up a second writer once the query is waiting.
type signalWait struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func (c *signalWait) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestWaitingClusterQueryUsesAvailableWriter(t *testing.T) {
	h := Hub{Config: Config{Store: OpenTestStore(t), StreamBeat: time.Hour}, agents: newAgents()}
	cluster := "waiting-query"
	full := h.agents.connect(cluster, "stalled", "")
	for range cap(full) {
		full <- api.Command{Type: "beat"}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c := &signalWait{Context: ctx, waiting: make(chan struct{})}
	result := make(chan error, 1)
	go func() { _, err := h.agents.query(c, cluster, "", api.Query{Op: "approves"}); result <- err }()
	select {
	case <-c.waiting:
	case <-ctx.Done():
		t.Fatal("query did not wait for a writer")
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := h.agentStream(w, r, cluster); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	req, err := http.NewRequestWithContext(ctx, "GET", server.URL+"?node=healthy", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	dec := json.NewDecoder(res.Body)
	var cmd api.Command
	if err := dec.Decode(&cmd); err != nil || cmd.Type != "sync" {
		t.Fatalf("initial sync: %s, %v", cmd.Type, err)
	}
	if err := dec.Decode(&cmd); err != nil || cmd.Query == nil {
		t.Fatalf("waiting query did not reach the available writer: %s, %v", cmd.Type, err)
	}
	h.agents.answer(cluster, cmd.ID, api.Reply{Allowed: true})
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}
