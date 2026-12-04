package hub

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"asservat.local/asservat/internal/api"
)

// Run another caller's deletion immediately before this caller's DELETE
// reaches PostgreSQL. The other caller uses a separate pool.
type beforeWatchDelete func()

func (f beforeWatchDelete) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(q.SQL, "DELETE FROM watches") {
		f()
	}
	return ctx
}

func (beforeWatchDelete) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestOnlyTheCallerThatDeletesAWatchIsAudited(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	owner := User{Name: uuid.NewString()}
	admin := User{Name: uuid.NewString(), Admin: true}
	w := api.Watch{ID: uuid.NewString(), Requester: owner.Name, Remaining: 1, CaptureRequest: api.CaptureRequest{Cluster: uuid.NewString()}}
	if err := store.CreateWatch(ctx, &w, nil); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteWatch(ctx, w.ID)
	winner := Hub{Config: Config{Store: store}, agents: newAgents()}
	if err := winner.Unwatch(ctx, User{Name: uuid.NewString()}, w.ID); err != ErrNotFound {
		t.Fatalf("unrelated caller: got %v, want not found", err)
	}
	config := store.db.Config()
	config.ConnConfig.Tracer = beforeWatchDelete(func() {
		if err := winner.Unwatch(ctx, owner, w.ID); err != nil {
			t.Errorf("owner deletion: %v", err)
		}
	})
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	loser := Hub{Config: Config{Store: &Store{db: pool}}, agents: newAgents()}
	if err := loser.Unwatch(ctx, admin, w.ID); err != ErrNotFound {
		t.Errorf("second deletion returned %v, want not found", err)
	}
	var actors []string
	err = store.db.QueryRow(ctx, `SELECT array_agg(actor) FROM audit WHERE action='watch.delete' AND detail->>'id'=$1`, w.ID).Scan(&actors)
	if err != nil || len(actors) != 1 || actors[0] != owner.Name {
		t.Fatalf("deletion audit actors %v, want only %s: %v", actors, owner.Name, err)
	}
}

func TestWatchDeletionCanRetryAfterAuditFailure(t *testing.T) {
	ctx := t.Context()
	store := storeAcceptingOnlyAudit(t, "watch.create")
	owner := User{Name: uuid.NewString()}
	w := api.Watch{ID: uuid.NewString(), Requester: owner.Name, Remaining: 1, CaptureRequest: api.CaptureRequest{Cluster: uuid.NewString(), Kind: api.KindLogs}, When: api.Condition{Kind: api.OnCrash}}
	if err := store.CreateWatch(ctx, &w, nil); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteWatch(ctx, w.ID)
	wake := make(chan struct{}, 1)
	h := Hub{Config: Config{Store: store}, agents: newAgents(), scheduled: map[string]chan struct{}{w.Cluster: wake}}
	node := h.agents.connect(w.Cluster, "node", "")
	if err := h.Unwatch(ctx, owner, w.ID); err == nil {
		t.Fatal("expected a deletion audit error")
	}
	active, err := store.ActiveWatches(ctx, w.Cluster)
	if err != nil || len(active) != 1 || active[0].ID != w.ID || len(node) != 0 || len(wake) != 0 {
		t.Fatalf("failed deletion left %d active watches, %d agent updates and %d scheduler updates: %v", len(active), len(node), len(wake), err)
	}
	if _, err := store.db.Exec(ctx, "DROP TABLE pg_temp.audit"); err != nil {
		t.Fatal(err)
	}
	if err := h.Unwatch(ctx, owner, w.ID); err != nil {
		t.Fatal("retry:", err)
	}
	active, err = store.ActiveWatches(ctx, w.Cluster)
	if err != nil || len(active) != 0 || len(node) != 1 || len(wake) != 1 {
		t.Fatalf("retry left %d active watches, %d agent updates and %d scheduler updates: %v", len(active), len(node), len(wake), err)
	}
	var deletions int
	if err := store.db.QueryRow(ctx, "SELECT count(*) FROM audit WHERE actor=$1 AND action='watch.delete' AND detail->>'id'=$2", owner.Name, w.ID).Scan(&deletions); err != nil || deletions != 1 {
		t.Fatalf("deletion audits for the owner: %d, %v", deletions, err)
	}
}
