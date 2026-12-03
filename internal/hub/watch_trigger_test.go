package hub

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"asservat.local/asservat/internal/api"
)

func TestCountedWatchFinishesAfterTriggerIsCancelled(t *testing.T) {
	for _, on := range []string{api.OnTime, api.OnCrash} {
		t.Run(on, func(t *testing.T) {
			ctx := t.Context()
			store := OpenTestStore(t)
			h := Hub{Config: Config{
				Store: store, Users: []StaticUser{{Name: "alice", Groups: []string{"admins"}}},
				AdminGroups: []string{"admins"}, Retention: time.Hour,
			}, agents: newAgents()}
			w := api.Watch{
				ID: uuid.NewString(), Requester: "alice", Remaining: 1, When: api.Condition{Kind: on},
				CaptureRequest: api.CaptureRequest{Cluster: uuid.NewString(), Namespace: "test", Workload: "Deployment/example", Kind: api.KindLogs},
			}
			if err := store.CreateWatch(ctx, &w, nil); err != nil {
				t.Fatal(err)
			}
			defer store.DeleteWatch(ctx, w.ID)
			stream := h.agents.connect(w.Cluster, "node", "")
			trigger, cancel := context.WithCancel(ctx)
			defer cancel()
			// Cancel once the capture exists and its creation has been audited.
			store.audited = cancel
			if on == api.OnTime {
				go func() {
					select {
					case cmd := <-stream:
						h.agents.answer(w.Cluster, cmd.ID, api.Reply{Pods: []api.Pod{{Name: "example", Node: "node"}}})
					case <-trigger.Done():
					}
				}()
				if _, err := h.fire(trigger, w.ID, "time fixture", "", on, "fixture time"); err != nil {
					t.Errorf("time trigger: %v", err)
				}
			} else {
				req := httptest.NewRequestWithContext(trigger, "POST", "/", strings.NewReader(fmt.Sprintf(`{"id":%q,"pod":"example","node":"node"}`, uuid.NewString())))
				req.SetPathValue("id", w.ID)
				if err := h.agentTrigger(httptest.NewRecorder(), req, w.Cluster); err != nil {
					t.Errorf("agent trigger: %v", err)
				}
			}
			made, err := store.CapturesOf(ctx, []string{w.ID})
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range made[w.ID] {
				defer store.DeleteCapture(ctx, c.ID)
			}
			if len(made[w.ID]) != 1 {
				t.Errorf("created %d captures", len(made[w.ID]))
			}
			if _, _, err := store.Watch(ctx, w.ID); err != ErrNotFound {
				t.Errorf("exhausted watch: got %v, want not found", err)
			}
			for len(stream) > 0 {
				cmd := <-stream
				if cmd.Type == "watches" && len(cmd.Watches) == 0 {
					return
				}
			}
			t.Error("the agent never received the empty watch list")
		})
	}
}
