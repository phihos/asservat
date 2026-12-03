package hub

import (
	"context"
	"fmt"
	"net/http/httptest"
	"slices"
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

func TestApprovalArmsAnOverdueOneShotWatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	store := OpenTestStore(t)
	h := Hub{Config: Config{
		Store: store, Users: []StaticUser{{Name: "alice", Groups: []string{"admins"}}},
		AdminGroups: []string{"admins"}, Approvals: 2, Retention: time.Hour, ScheduleRetry: time.Second,
	}, agents: newAgents(), scheduled: make(chan struct{})}
	w := api.Watch{
		ID: uuid.NewString(), Requester: "alice", Remaining: 1, Sensitive: true,
		When:           api.Condition{Kind: api.OnTime, Params: map[string]string{"at": time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)}},
		CaptureRequest: api.CaptureRequest{Cluster: uuid.NewString(), Namespace: "test", Workload: "Deployment/example", Kind: api.KindCoredump},
	}
	if err := store.CreateWatch(ctx, &w, nil); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteWatch(t.Context(), w.ID)
	stream := h.agents.connect(w.Cluster, "node", "")
	go func() {
		for {
			select {
			case cmd := <-stream:
				if cmd.Type == "query" {
					h.agents.answer(w.Cluster, cmd.ID, api.Reply{Pods: []api.Pod{{Name: "example", Node: "node"}}})
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	stopped := make(chan struct{})
	go func() { defer close(stopped); h.RunSchedule(ctx) }()
	defer func() { cancel(); <-stopped }()
	// An unbuffered wakeup is accepted only when the previous scan has finished.
	wake := func() {
		t.Helper()
		select {
		case h.scheduled <- struct{}{}:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	made := func() []api.WatchCapture {
		t.Helper()
		list, err := store.CapturesOf(ctx, []string{w.ID})
		if err != nil {
			t.Fatal(err)
		}
		return list[w.ID]
	}
	wake()
	if captures := made(); len(captures) != 0 {
		t.Fatal("capture before approval", captures)
	}
	partial, err := h.ApproveWatch(ctx, User{Name: "first", Admin: true}, w.ID)
	if err != nil || partial.Approver != "" || !slices.Equal(partial.Approvals, []string{"first"}) {
		t.Fatalf("first approval response: %+v, %v", partial, err)
	}
	wake()
	wake()
	if captures := made(); len(captures) != 0 {
		t.Fatal("capture before final approval", captures)
	}
	approved, err := h.ApproveWatch(ctx, User{Name: "root", Admin: true}, w.ID)
	if err != nil || approved.Approver == "" || !slices.Equal(approved.Approvals, []string{"first", "root"}) {
		t.Fatalf("approval response: %+v, %v", approved, err)
	}
	wake()
	wake()
	captures := made()
	for _, capture := range captures {
		defer store.DeleteCapture(t.Context(), capture.ID)
	}
	if len(captures) != 1 {
		t.Fatalf("captures after approval: %d, want 1", len(captures))
	}
}
