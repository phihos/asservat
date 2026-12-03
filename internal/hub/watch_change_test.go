package hub

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"asservat.local/asservat/internal/api"
)

func TestCommittedWatchReachesAgentsAfterRequesterDisconnects(t *testing.T) {
	store := OpenTestStore(t)
	ctx, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	store.audited = disconnect // after the creation audit, before the automatic approval audit
	cluster := uuid.NewString()
	h := Hub{Config: Config{Store: store, AllowSelfApproval: true}, agents: newAgents(), scheduled: map[string]chan struct{}{cluster: make(chan struct{}, 1)}}
	stream := h.agents.connect(cluster, "node", "")
	go func() {
		select {
		case cmd := <-stream:
			h.agents.answer(cluster, cmd.ID, api.Reply{Selector: "app=example"})
		case <-ctx.Done():
		}
	}()
	user := User{Name: uuid.NewString(), Admin: true}
	in := api.WatchRequest{CaptureRequest: api.CaptureRequest{Cluster: cluster, Namespace: "test", Workload: "Deployment/example", Kind: api.KindCoredump}, When: api.Condition{Kind: api.OnCrash}}
	w, err := h.Watch(ctx, user, in)
	defer store.DeleteWatch(t.Context(), w.ID)
	if err != nil {
		t.Errorf("complete watch creation: %v", err)
	}
	entries, err := store.AuditLog(t.Context(), time.Now().Add(time.Hour), 0, 3, "", user.Name)
	if err != nil || len(entries) != 2 || entries[0].Action != "watch.approve" || entries[1].Action != "watch.create" {
		t.Errorf("creation and approval audit: %+v, %v", entries, err)
	}
	select {
	case cmd := <-stream:
		if len(cmd.Watches) != 1 || cmd.Watches[0].ID != w.ID || cmd.Watches[0].Approver != user.Name {
			t.Errorf("agent watch update: %+v", cmd)
		}
	default:
		t.Error("the connected agent did not receive the committed watch")
	}
	select {
	case <-h.scheduled[cluster]:
	default:
		t.Error("the scheduler was not notified")
	}
}

func TestWatchRefreshFailureStillNotifiesLocalListeners(t *testing.T) {
	store := OpenTestStore(t)
	store.Close()
	h := Hub{Config: Config{Store: store}, agents: newAgents(), scheduled: map[string]chan struct{}{"edge": make(chan struct{}, 1)}, watchers: map[eventHints]struct{}{}}
	updates, unsubscribe := h.subscribe()
	defer unsubscribe()
	h.agents.connect("edge", "node", "")
	h.pushWatches(t.Context(), "edge")
	select {
	case <-updates[captureHint]:
	default:
		t.Error("console missed the change after agent refresh failed")
	}
	select {
	case <-h.scheduled["edge"]:
	default:
		t.Error("scheduler missed the change after agent refresh failed")
	}
}
