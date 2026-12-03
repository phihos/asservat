package hub

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"asservat.local/asservat/internal/api"
)

func TestFinalApprovalDispatchesItsTasksOnce(t *testing.T) {
	for _, scenario := range []string{"overlapping approvals", "final approver disconnects"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			store := OpenTestStore(t)
			c := api.Capture{ID: uuid.NewString(), Requester: "requester", Sensitive: true, State: api.StatePendingApproval, ExpiresAt: time.Now().Add(time.Hour), CaptureRequest: api.CaptureRequest{Cluster: uuid.NewString()}, Tasks: []api.Task{{Pod: "pod", Node: "node", State: api.StateQueued}}}
			if err := store.CreateCapture(ctx, c); err != nil {
				t.Fatal(err)
			}
			defer store.DeleteCapture(ctx, c.ID)
			h := Hub{Config: Config{Store: store}, agents: newAgents()}
			node := h.agents.connect(c.Cluster, "node", "")
			decision, disconnect := context.WithCancel(ctx)
			defer disconnect()
			if scenario == "overlapping approvals" {
				h.Approvals = 2
				// The final approval arrives after the partial approval is durable but
				// before the first caller reads back the current capture.
				store.audited = func() {
					store.audited = nil
					if _, err := h.Decide(ctx, User{Name: "second", Admin: true}, c.ID, api.StateQueued, ""); err != nil {
						t.Errorf("final approval: %v", err)
					}
				}
			} else {
				store.audited = disconnect
			}
			if _, err := h.Decide(decision, User{Name: "first", Admin: true}, c.ID, api.StateQueued, ""); err != nil {
				t.Errorf("decide: %v", err)
			}
			if len(node) != 1 {
				t.Fatalf("queued %d task commands, want one", len(node))
			}
			if cmd := <-node; cmd.Type != "task" || cmd.ID != c.ID || cmd.Task == nil || cmd.Task.Pod != "pod" {
				t.Fatal(cmd)
			}
		})
	}
}
