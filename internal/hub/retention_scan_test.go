package hub

import (
	"context"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"asservat.local/asservat/internal/api"
)

// Hold the result of the first scan query until the capture has expired.
// This reproduces a slow database round trip without changing the SQL.
type delayExpiryScan struct {
	until time.Time
}

func (d delayExpiryScan) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (d delayExpiryScan) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
	time.Sleep(time.Until(d.until))
}

func TestExpiryScanAccountsForACaptureDueDuringTheScan(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	c := api.Capture{ID: uuid.NewString(), State: api.StateCompleted}
	if err := store.CreateCapture(ctx, c, 150*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(ctx, c.ID)
	stored, err := store.Capture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	deadline := stored.ExpiresAt
	config := store.db.Config()
	config.ConnConfig.Tracer = delayExpiryScan{until: deadline.Add(time.Millisecond)}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	scanner := Store{db: pool}
	due, next, err := scanner.Expired(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(due, c.ID) && (next == nil || next.After(deadline)) {
		t.Fatalf("capture %s was skipped and no wakeup scheduled by %s (next %v)", c.ID, deadline, next)
	}
}

func TestRetentionTimerUsesDatabaseTime(t *testing.T) {
	store := OpenTestStore(t)
	var databaseNow time.Time
	if err := store.db.QueryRow(t.Context(), "SELECT now()").Scan(&databaseNow); err != nil {
		t.Fatal(err)
	}
	c := api.Capture{ID: uuid.NewString(), State: api.StateCompleted}
	if err := store.CreateCapture(t.Context(), c, time.Minute); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(t.Context(), c.ID)

	// A hub two minutes behind the database still wakes within one minute.
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(databaseNow.Add(-2 * time.Minute)))
		_, wake, err := store.Expired(t.Context())
		if err != nil || wake == nil {
			t.Fatalf("next retention scan: %v, %v", wake, err)
		}
		if delay := time.Until(*wake); delay > time.Minute {
			t.Fatalf("database expiry within one minute schedules the hub in %s", delay)
		}
	})
}

func TestCaptureGetsItsFullRetentionOnCreation(t *testing.T) {
	store := OpenTestStore(t)
	h := Hub{Config: Config{Store: store, Retention: time.Minute}}
	var databaseNow time.Time
	if err := store.db.QueryRow(t.Context(), "SELECT now()").Scan(&databaseNow); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(databaseNow.Add(-2 * time.Minute)))
		c, err := h.record(t.Context(), User{Name: "fixture"}, api.CaptureRequest{Kind: api.KindLogs}, nil, "capture.create", "")
		if err != nil {
			t.Fatal(err)
		}
		defer store.DeleteCapture(t.Context(), c.ID)
		if got := c.ExpiresAt.Sub(c.CreatedAt); got != h.Retention {
			t.Fatalf("capture lifetime from stored creation to expiry = %s, want %s", got, h.Retention)
		}
	})
}
