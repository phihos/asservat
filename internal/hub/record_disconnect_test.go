package hub

import (
	"context"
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
	c, err := h.record(request, User{Name: owner}, api.CaptureRequest{Cluster: cluster, Kind: api.KindLogs}, []api.Pod{{Name: "pod", Node: "node"}}, "capture.request", "")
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
	log, err := store.AuditLog(ctx, time.Now().Add(time.Hour), 0, 10, c.ID, owner)
	if err != nil || len(log) != 1 || log[0].Action != "capture.request" {
		t.Fatalf("request audit: %+v, %v", log, err)
	}
	if len(h.changed) != 1 {
		t.Fatal("retention was not notified")
	}
}
