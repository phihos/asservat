package hub

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"asservat.local/asservat/internal/api"
)

type afterTestQuery func(pgx.TraceQueryEndData)

func (afterTestQuery) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}
func (f afterTestQuery) TraceQueryEnd(_ context.Context, _ *pgx.Conn, result pgx.TraceQueryEndData) {
	if result.Err == nil {
		f(result)
	}
}

func TestRecordedRequestSurvivesDisconnect(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	request, disconnect := context.WithCancel(ctx)
	defer disconnect()
	config := store.db.Config()
	config.ConnConfig.Tracer = afterTestQuery(func(result pgx.TraceQueryEndData) {
		// PostgreSQL has committed the capture and tasks; its caller is still in Exec.
		if result.CommandTag.Insert() {
			disconnect()
		}
	})
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	h := Hub{Config: Config{Store: &Store{db: pool}, Retention: time.Hour}, agents: newAgents(), changed: make(chan struct{}, 1)}
	cluster := uuid.NewString()
	owner := uuid.NewString()
	node := h.agents.connect(cluster, "node", "")
	defer store.db.Exec(ctx, "DELETE FROM captures WHERE requester=$1", owner)
	c, err := h.record(request, User{Name: owner}, api.CaptureRequest{Cluster: cluster, Kind: api.KindLogs}, []api.Pod{{Name: "pod", Node: "node"}}, "", "")
	if request.Err() == nil {
		t.Fatal("fixture did not disconnect the requester")
	}
	if len(node) != 1 {
		t.Fatalf("sent %d task commands after committing the request, want one (record returned %v)", len(node), err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if cmd := <-node; cmd.ID != c.ID || cmd.Task == nil || cmd.Task.Pod != "pod" {
		t.Fatal(cmd)
	}
	log, err := store.AuditLog(ctx, nil, 0, 10, c.ID, owner)
	if err != nil || len(log) != 1 || log[0].Action != "capture.request" {
		t.Fatalf("request audit: %+v, %v", log, err)
	}
	if len(h.changed) != 1 {
		t.Fatal("retention was not notified")
	}
}

func TestTriggerSlotBecomesVisibleWithItsCapture(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	w := api.Watch{ID: uuid.NewString(), Requester: "alice", Remaining: 2, CaptureRequest: api.CaptureRequest{Cluster: uuid.NewString(), Kind: api.KindLogs}, When: api.Condition{Kind: api.OnCrash}}
	if err := store.CreateWatch(ctx, &w, nil); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteWatch(ctx, w.ID)
	defer store.db.Exec(ctx, "DELETE FROM captures WHERE cluster=$1", w.Cluster)
	config := store.db.Config()
	observed := false
	config.ConnConfig.Tracer = afterTestQuery(func(result pgx.TraceQueryEndData) {
		if observed || !result.CommandTag.Insert() {
			return
		}
		observed = true
		left, _, err := store.Watch(ctx, w.ID)
		if err != nil || left.Remaining != 2 {
			t.Errorf("while the capture insert is uncommitted, a second connection saw remaining=%d; want 2 (err=%v)", left.Remaining, err)
		}
	})
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	h := Hub{Config: Config{Store: &Store{db: pool}, Retention: time.Hour, Users: []StaticUser{{Name: "alice", Groups: []string{"admins"}}}, AdminGroups: []string{"admins"}}, agents: newAgents()}
	r := httptest.NewRequestWithContext(ctx, "POST", "/", strings.NewReader(`{"id":"`+uuid.NewString()+`","pod":"p","node":"n"}`))
	r.SetPathValue("id", w.ID)
	if err := h.agentTrigger(httptest.NewRecorder(), r, w.Cluster); err != nil {
		t.Fatal(err)
	}
	left, _, err := store.Watch(ctx, w.ID)
	if err != nil || !observed || left.Remaining != 1 {
		t.Fatalf("after trigger: remaining=%d, observed=%v, err=%v", left.Remaining, observed, err)
	}
}
