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
