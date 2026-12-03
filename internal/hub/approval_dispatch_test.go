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

func TestApprovalDispatchesRemainingPodsAfterOneStartedOnReconnect(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	c := api.Capture{ID: uuid.NewString(), Requester: "requester", Sensitive: true, State: api.StatePendingApproval, ExpiresAt: time.Now().Add(time.Hour), CaptureRequest: api.CaptureRequest{Cluster: uuid.NewString()},
		Tasks: []api.Task{{Pod: "first", Node: "a", State: api.StateQueued}, {Pod: "next", Node: "b", State: api.StateQueued}}}
	if err := store.CreateCapture(ctx, c); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(ctx, c.ID)
	h := Hub{Config: Config{Store: store}, agents: newAgents()}
	first := h.agents.connect(c.Cluster, "a", "")
	next := h.agents.connect(c.Cluster, "b", "")
	// A reconnect picks up one task as soon as the approval commits. A
	// subsequent stop must also reach the task that has yet to be sent.
	store.audited = func() {
		open, err := store.OpenTasks(ctx, c.Cluster, "a")
		if err != nil || len(open) != 1 || open[0].ID != c.ID {
			t.Fatalf("open tasks: %+v, %v", open, err)
		}
		if err := store.SetTask(ctx, c.ID, api.TaskStatus{Pod: "first", State: api.StateRunning}); err != nil {
			t.Fatal(err)
		}
		if stopped, err := store.Stop(ctx, c.ID); !stopped || err != nil {
			t.Fatal(stopped, err)
		}
	}
	if _, err := h.Decide(ctx, User{Name: "admin", Admin: true}, c.ID, api.StateQueued, ""); err != nil {
		t.Fatal(err)
	}
	if len(first) != 0 || len(next) != 1 {
		t.Fatalf("dispatched %d tasks to the running node and %d to the waiting node", len(first), len(next))
	}
	if cmd := <-next; cmd.ID != c.ID || cmd.Task == nil || cmd.Task.Pod != "next" || !cmd.Task.Stopped {
		t.Fatalf("queued assignment: %+v", cmd.Task)
	}
}
