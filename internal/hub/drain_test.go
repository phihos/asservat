package hub

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"asservat.local/asservat/internal/api"
)

func TestDrainFinishesWhenOnlyDisconnectedTasksRemain(t *testing.T) {
	dsn := os.Getenv("ASSERVAT_TEST_DSN")
	if dsn == "" {
		t.Skip("ASSERVAT_TEST_DSN is not set")
	}
	store, err := OpenStore(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, disconnect := range []bool{false, true} {
		name := "agent finishes"
		if disconnect {
			name = "agent disconnects"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			h := Hub{Config: Config{Store: store}, agents: newAgents(), watchers: make(map[chan string]struct{}), quiet: make(chan struct{})}
			ch := h.agents.connect("edge", "a", "")
			h.agents.connect("other", "b", "")
			c := api.Capture{ID: uuid.NewString(), Requester: "fixture", CaptureRequest: api.CaptureRequest{Cluster: "edge"},
				State: api.StateRunning, ExpiresAt: time.Now().Add(time.Hour), Tasks: []api.Task{
					{Pod: "online", Node: "a", State: api.StateRunning}, {Pod: "offline", Node: "b", State: api.StateRunning},
				}}
			if err := store.CreateCapture(ctx, c); err != nil {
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
				h.hint("agents")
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
