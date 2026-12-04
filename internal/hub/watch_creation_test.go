package hub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"asservat.local/asservat/internal/api"
)

func TestWatchCreationReturnsTheInsertedWatchAfterItEnds(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	store := OpenTestStore(t)
	h := Hub{Config: Config{Store: store}, agents: newAgents()}
	stream := h.agents.connect("edge", "node", "")
	go func() {
		select {
		case cmd := <-stream:
			h.agents.answer("edge", cmd.ID, api.Reply{Selector: "app=example"})
		case <-ctx.Done():
		}
	}()
	user := User{Name: uuid.NewString(), Admin: true}
	var inserted api.Watch
	// Exhaust this one-shot watch after its creation is audited, before the
	// handler can read it back or send its response.
	store.audited = func() {
		rows, err := store.Watches(ctx, user.Name)
		if err != nil || len(rows) != 1 {
			t.Fatalf("inserted watch: %v, %v", rows, err)
		}
		inserted = rows[0]
		store.audited = nil
		request := inserted.CaptureRequest
		request.Watch = inserted.ID
		capture, err := h.record(ctx, user, request, nil, "", "fixture")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.DeleteCapture(context.Background(), capture.ID) })
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/watches", strings.NewReader(
		`{"cluster":"edge","namespace":"test","workload":"Deployment/example","kind":"pod-state","when":{"kind":"time","params":{"at":"2000-01-01T00:00:00Z"}}}`))
	res := httptest.NewRecorder()
	if err := h.createWatch(res, req, user); err != nil {
		t.Fatalf("create after last trigger: %v", err)
	}
	var got api.Watch
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if res.Code != http.StatusCreated || got.ID == "" || got.ID != inserted.ID || got.CreatedAt.IsZero() || !got.CreatedAt.Equal(inserted.CreatedAt) || got.Remaining != 1 {
		t.Fatalf("creation response: %d, %+v", res.Code, got)
	}
}

func TestFailedWatchCreationAuditLeavesNothingArmed(t *testing.T) {
	for _, failOn := range []string{"watch.create", "watch.approve"} {
		t.Run(failOn, func(t *testing.T) {
			ctx := t.Context()
			allowed := ""
			if failOn == "watch.approve" {
				allowed = "watch.create"
			}
			store := storeAcceptingOnlyAudit(t, allowed)
			cluster := uuid.NewString()
			wake := make(chan struct{}, 1)
			h := Hub{Config: Config{Store: store, AllowSelfApproval: true}, agents: newAgents(), scheduled: map[string]chan struct{}{cluster: wake}}
			node := h.agents.connect(cluster, "node", "")
			actor := User{Name: uuid.NewString(), Admin: true}
			defer store.db.Exec(ctx, "DELETE FROM watches WHERE requester=$1", actor.Name)
			kind := api.KindLogs
			if failOn == "watch.approve" {
				kind = api.KindCoredump
			}
			in := api.WatchRequest{CaptureRequest: api.CaptureRequest{Cluster: cluster, Namespace: "test", Workload: "Deployment/example", Kind: kind}, When: api.Condition{Kind: api.OnCrash}}
			create := func() (api.Watch, error) {
				go func() {
					select {
					case cmd := <-node:
						h.agents.answer(cluster, cmd.ID, api.Reply{Selector: "app=example"})
					case <-ctx.Done():
					}
				}()
				return h.Watch(ctx, actor, in)
			}
			if _, err := create(); err == nil {
				t.Fatal("expected watch audit failure")
			}
			list, err := store.ActiveWatches(ctx, cluster)
			if err != nil {
				t.Fatal(err)
			}
			entries, err := store.AuditLog(ctx, nil, 0, 3, "", actor.Name)
			if err != nil {
				t.Fatal(err)
			}
			if len(list) != 0 || len(entries) != 0 || len(node) != 0 || len(wake) != 0 {
				t.Fatalf("failed creation left %d active watches, %d audits, %d agent updates and %d scheduler notifications", len(list), len(entries), len(node), len(wake))
			}
			if _, err := store.db.Exec(ctx, "DROP TABLE pg_temp.audit"); err != nil {
				t.Fatal(err)
			}
			watch, err := create()
			if err != nil {
				t.Fatal("retry:", err)
			}
			list, err = store.ActiveWatches(ctx, cluster)
			if err != nil || len(list) != 1 || list[0].ID != watch.ID || len(node) != 1 || len(wake) != 1 {
				t.Fatal("retry", list, err)
			}
		})
	}
}
