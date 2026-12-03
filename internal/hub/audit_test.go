package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"asservat.local/asservat/internal/api"
)

func TestAuditDetailWithoutPreparedStatements(t *testing.T) {
	ctx := t.Context()
	cfg := OpenTestStore(t).db.Config()
	cfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	store := Store{db: pool}
	t.Cleanup(store.Close)
	actor := "fixture-" + uuid.NewString()
	detail := map[string]string{"reason": "a quoted \"value\""}
	if err := store.Audit(ctx, actor, "capture.request", "", detail); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, "DELETE FROM audit WHERE actor = $1", actor)
	entries, err := store.AuditLog(ctx, time.Now().Add(time.Hour), 0, 1, "", actor)
	if err != nil || len(entries) != 1 {
		t.Fatalf("audit entries: %v, %v", entries, err)
	}
	var got map[string]string
	if err := json.Unmarshal(entries[0].Detail, &got); err != nil || got["reason"] != detail["reason"] {
		t.Fatalf("audit detail: %s, %v", entries[0].Detail, err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

// An installation that sends its logs to a SIEM gets the audit log there
// too: with AuditTo, every entry is also written as one line of JSON, the
// same as GET /api/audit returns it. Without it nothing is written.
func TestAuditEntriesAreAlsoWrittenAsLines(t *testing.T) {
	ctx := context.Background()
	store := OpenTestStore(t)

	// Nothing is written unless it was asked for.
	actor := "auditor-" + uuid.NewString()[:8]
	if err := store.Audit(ctx, actor, "capture.request", "", map[string]string{"workload": "Deployment/api"}); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	store.AuditTo(&out)
	// A capture is named only while it exists; none is needed for the line.
	if err := store.Audit(ctx, actor, "artifact.download", "", map[string]string{"file": "api-1/capture.pcap"}); err != nil {
		t.Fatal(err)
	}
	// Entries of the same moment stay whole lines.
	var all sync.WaitGroup
	for range 20 {
		all.Go(func() { store.Audit(ctx, actor, "artifact.view", "", map[string]string{"file": "api-1/app.log"}) })
	}
	all.Wait()

	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 21 {
		t.Fatalf("%d lines, want 21: %s", len(lines), out.String())
	}
	var first struct {
		Log    string            `json:"log"`
		ID     int64             `json:"id"`
		At     time.Time         `json:"at"`
		Actor  string            `json:"actor"`
		Action string            `json:"action"`
		Detail map[string]string `json:"detail"`
	}
	for _, line := range lines {
		if err := json.Unmarshal([]byte(line), &first); err != nil {
			t.Fatalf("a line is no JSON: %q: %v", line, err)
		}
	}
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first.Log != "audit" || first.Actor != actor || first.Action != "artifact.download" || first.Detail["file"] != "api-1/capture.pcap" || time.Since(first.At) > time.Minute {
		t.Fatalf("the line: %s", lines[0])
	}
	// An entry about a capture names it by its ID and its number.
	c := api.Capture{ID: uuid.NewString(), Requester: actor, State: api.StateRunning, ExpiresAt: time.Now().Add(time.Hour)}
	c.Cluster, c.Namespace, c.Workload = "a"+c.ID[:8], "payments", "Deployment/api"
	if err := store.CreateCapture(ctx, c); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(ctx, c.ID)
	out.Reset()
	if err := store.Audit(ctx, actor, "capture.request", c.ID, nil); err != nil {
		t.Fatal(err)
	}
	var about struct {
		Capture string `json:"capture"`
		Number  int64  `json:"number"`
	}
	if err := json.Unmarshal(out.Bytes(), &about); err != nil || about.Capture != c.ID || about.Number == 0 {
		t.Fatalf("the line of an entry about a capture: %s (%v)", out.String(), err)
	}
	// A line that cannot be written leaves the entry in the log.
	store.AuditTo(failingWriter{})
	if err := store.Audit(ctx, actor, "capture.stop", c.ID, nil); err != nil {
		t.Fatal("an entry whose line could not be written:", err)
	}
	store.AuditTo(&out)

	// The line is the entry of the log: the same number and moment.
	log, err := store.AuditLog(ctx, time.Now().Add(time.Hour), math.MaxInt64, 200, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range log {
		if e.ID == first.ID {
			if !e.At.Equal(first.At) || e.Actor != actor {
				t.Fatalf("the entry %+v is not the line %s", e, lines[0])
			}
			return
		}
	}
	t.Fatal("the line names no entry of the log:", lines[0])
}

// The console's audit log follows what happens: every entry is hinted at
// on the stream of events, as "audit", which names nothing. A change of a
// capture is hinted at as "changed", as before, and the two are told apart:
// who watches captures is not made to load them anew for every file that
// someone opens.
func TestAnAuditEntryIsHintedAt(t *testing.T) {
	ctx := context.Background()
	store := OpenTestStore(t)
	h, err := New(Config{Store: store, Blobs: DirBlobs(t.TempDir()), MasterKey: bytes.Repeat([]byte{7}, 32), Retention: time.Hour, WorkDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	hints := make(chan string, 8)
	h.mu.Lock()
	h.watchers[hints] = struct{}{}
	h.mu.Unlock()
	if err := store.Audit(ctx, "auditor", "artifact.view", "", map[string]string{"name": "api-1/app.log"}); err != nil {
		t.Fatal(err)
	}
	select {
	case hint := <-hints:
		if hint != "audit" {
			t.Fatalf("an audit entry is hinted at as %q", hint)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("an audit entry is not hinted at")
	}
	h.notify("")
	if hint := <-hints; hint != "changed" {
		t.Fatalf("a change is hinted at as %q", hint)
	}
}

// An auditor asks who did what with one capture, or what one person did:
// the log answers that without being read from its newest entry down. It
// is narrowed by capture and by actor, and paged as before.
func TestTheAuditLogIsNarrowedByCaptureAndByActor(t *testing.T) {
	ctx := context.Background()
	store := OpenTestStore(t)
	one, other := uuid.NewString(), uuid.NewString()
	who := "auditor-" + one[:8]
	for _, e := range []struct{ actor, action, capture string }{
		{who, "capture.request", one}, {"someone-else", "artifact.download", one}, {who, "artifact.view", other}, {who, "artifact.download", one},
	} {
		if err := store.Audit(ctx, e.actor, e.action, e.capture, map[string]string{"name": "api-1/app.log"}); err != nil {
			t.Fatal(err)
		}
	}
	all := time.Now().Add(time.Hour)
	of := func(capture, actor string, limit int) []AuditEntry {
		t.Helper()
		list, err := store.AuditLog(ctx, all, math.MaxInt64, limit, capture, actor)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	if list := of(one, "", 50); len(list) != 3 || list[0].Action != "artifact.download" || list[0].Actor != who || list[2].Action != "capture.request" {
		t.Fatalf("the entries of one capture, newest first: %+v", list)
	}
	if list := of(one, who, 50); len(list) != 2 {
		t.Fatalf("what one person did with one capture: %+v", list)
	}
	if list := of("", who, 50); len(list) != 3 {
		t.Fatalf("what one person did: %+v", list)
	}
	// Paged as the whole log is: the second page begins below the first.
	first := of(one, "", 2)
	if len(first) != 2 {
		t.Fatalf("a page of two: %+v", first)
	}
	rest, err := store.AuditLog(ctx, first[1].At, first[1].ID, 50, one, "")
	if err != nil || len(rest) != 1 || rest[0].Action != "capture.request" {
		t.Fatalf("the next page: %+v %v", rest, err)
	}
}

// A client that goes away while its request is answered, as a browser that
// closes a page, is no failure of the hub: it is not written into the log
// as an error, where an operator would look into it. What does fail is.
func TestAClientThatGoesAwayIsNoError(t *testing.T) {
	var log bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(before)
	told(fmt.Errorf("the captures: %w", context.Canceled))
	if strings.Contains(log.String(), "level=ERROR") {
		t.Errorf("a client that went away is logged as %s", log.String())
	}
	log.Reset()
	if s := told(errors.New("the database is gone")); s.code != 500 || !strings.Contains(log.String(), "level=ERROR") {
		t.Errorf("a failure is answered with %d and logged as %q", s.code, log.String())
	}
}
