package hub

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"asservat.local/asservat/internal/api"
)

func TestDrainFinishesWhenOnlyDisconnectedTasksRemain(t *testing.T) {
	store := OpenTestStore(t)
	for _, disconnect := range []bool{false, true} {
		name := "agent finishes"
		if disconnect {
			name = "agent disconnects"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			h := Hub{Config: Config{Store: store}, agents: newAgents(), watchers: make(map[eventHints]struct{}), quiet: make(chan struct{})}
			ch := h.agents.connect("edge", "a", "")
			h.agents.connect("other", "b", "")
			c := api.Capture{ID: uuid.NewString(), Requester: "fixture", CaptureRequest: api.CaptureRequest{Cluster: "edge"},
				State: api.StateRunning, Tasks: []api.Task{
					{Pod: "online", Node: "a", State: api.StateRunning}, {Pod: "offline", Node: "b", State: api.StateRunning},
				}}
			if err := store.CreateCapture(ctx, c, time.Hour); err != nil {
				t.Fatal(err)
			}
			defer store.DeleteCapture(t.Context(), c.ID)
			if disconnect {
				h.uploading(1) // the file upload uses its own connection
			}
			done := make(chan error, 1)
			go func() { done <- h.Drain(ctx) }()
			select {
			case cmd := <-ch:
				if cmd.Type != "stop" || cmd.ID != c.ID {
					t.Fatalf("unexpected command: %+v", cmd)
				}
			case <-ctx.Done():
				t.Fatal("agent did not receive stop")
			}
			if disconnect {
				h.agents.disconnect("edge", "a", ch)
				h.hint(agentHint)
				select {
				case err := <-done:
					t.Fatalf("drain returned during an upload: %v", err)
				case <-time.After(100 * time.Millisecond):
				}
				h.uploading(-1)
			} else {
				if err := store.SetTask(ctx, c.ID, api.TaskStatus{Pod: "online", State: api.StateCompleted}); err != nil {
					t.Fatal(err)
				}
				h.notify(c.ID)
			}
			if err := <-done; err != nil {
				t.Fatalf("only unreachable tasks remain: %v", err)
			}
		})
	}
}

func TestDrainWaitsForStoppedTaskAfterAuditFailure(t *testing.T) {
	store := storeAcceptingOnlyAudit(t, "capture.request")
	cluster := uuid.NewString()
	h := Hub{Config: Config{Store: store}, agents: newAgents(), watchers: make(map[eventHints]struct{}), quiet: make(chan struct{})}
	commands := h.agents.connect(cluster, "node", "")
	c := api.Capture{ID: uuid.NewString(), Requester: "fixture", CaptureRequest: api.CaptureRequest{Cluster: cluster}, State: api.StateRunning,
		Tasks: []api.Task{{Pod: "pod", Node: "node", State: api.StateRunning}}}
	if err := store.CreateCapture(t.Context(), c, time.Hour); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(t.Context(), c.ID)
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	err := h.Drain(ctx)
	if len(commands) != 1 || (<-commands).Type != "stop" {
		t.Fatal("missing stop command")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("drain returned %v while the connected task still had its final files to send", err)
	}
}
