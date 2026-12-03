package hub

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"asservat.local/asservat/internal/api"
)

// Interleave a deletion after PostgreSQL returns the first watch list, before
// that list is delivered. The deletion's refresh uses an independent pool.
type afterWatchList func()

func (afterWatchList) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}
func (f afterWatchList) TraceQueryEnd(_ context.Context, _ *pgx.Conn, result pgx.TraceQueryEndData) {
	if result.Err == nil && result.CommandTag.Select() {
		f()
	}
}

func TestDelayedWatchListCannotRestoreADeletedWatch(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	cluster := uuid.NewString()
	owner := User{Name: uuid.NewString()}
	w := api.Watch{ID: uuid.NewString(), Requester: owner.Name, Remaining: 1, CaptureRequest: api.CaptureRequest{Cluster: cluster, Kind: api.KindLogs}, When: api.Condition{Kind: api.OnCrash}}
	if err := store.CreateWatch(ctx, &w, nil); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteWatch(ctx, w.ID)
	agents := newAgents()
	stream := agents.connect(cluster, "node", "")
	newer := Hub{Config: Config{Store: store}, agents: agents}
	config := store.db.Config()
	config.ConnConfig.Tracer = afterWatchList(func() {
		if err := newer.Unwatch(ctx, owner, w.ID); err != nil {
			t.Errorf("remove watch: %v", err)
		}
	})
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	older := Hub{Config: Config{Store: &Store{db: pool}}, agents: agents}
	older.pushWatches(ctx, cluster)
	if len(stream) == 0 {
		t.Fatal("no watch list delivered")
	}
	var last api.Command
	for len(stream) > 0 {
		last = <-stream
	}
	if last.Type != "watches" || len(last.Watches) != 0 {
		t.Fatalf("agent's final watch list after deletion: %+v", last.Watches)
	}
}
