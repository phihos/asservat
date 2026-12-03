package hub

import (
	"context"
	"testing"
	"time"

	"asservat.local/asservat/internal/api"
)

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
	a.broadcast("east", api.Command{Type: "watches", Watches: []api.Watch{{ID: "scheduled"}}})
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
