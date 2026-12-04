package hub

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"asservat.local/asservat/internal/api"
)

func storeAcceptingOnlyRequestAudits(t *testing.T) *Store {
	t.Helper()
	ctx := t.Context()
	store := OpenTestStore(t)
	config := store.db.Config()
	config.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	// Reject just this connection's audit insert. All other tables are the installation's.
	if _, err := pool.Exec(ctx, `CREATE TEMP TABLE audit (LIKE audit INCLUDING DEFAULTS, CHECK (action = 'capture.request'))`); err != nil {
		t.Fatal(err)
	}
	return &Store{db: pool}
}

func TestTriggerCanRetryAfterItsCaptureAuditFails(t *testing.T) {
	ctx := t.Context()
	store := storeAcceptingOnlyRequestAudits(t)
	var lines bytes.Buffer
	store.AuditTo(&lines)
	h := Hub{Config: Config{Store: store, Retention: time.Hour}, agents: newAgents()}
	w := api.Watch{ID: uuid.NewString(), Requester: uuid.NewString(), Remaining: 1, CaptureRequest: api.CaptureRequest{Cluster: uuid.NewString(), Kind: api.KindLogs}}
	if err := store.CreateWatch(ctx, &w, nil); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteWatch(ctx, w.ID)
	defer store.db.Exec(ctx, "DELETE FROM captures WHERE requester=$1", w.Requester)
	node := h.agents.connect(w.Cluster, "node", "")
	const key = "synthetic event"
	request := w.CaptureRequest
	request.Watch = w.ID
	record := func() (api.Capture, error) {
		n, err := store.FireWatchOnce(ctx, w.ID, key)
		if err != nil {
			return api.Capture{}, err
		}
		return h.recordTrigger(ctx, User{Name: w.Requester}, request, []api.Pod{{Name: "pod", Node: "node"}}, "", key, n)
	}
	if _, err := record(); err == nil {
		t.Fatal("expected the audit insertion to fail")
	}
	if len(node) != 0 || lines.Len() != 0 {
		t.Fatal("failed recording dispatched or emitted an audit line")
	}
	if _, err := store.db.Exec(ctx, "DROP TABLE pg_temp.audit"); err != nil {
		t.Fatal(err)
	}
	capture, err := record()
	if err != nil {
		t.Fatal("retry:", err)
	}
	made, err := store.CapturesOf(ctx, []string{w.ID})
	if err != nil || len(made[w.ID]) != 1 || made[w.ID][0].ID != capture.ID {
		t.Fatalf("after retry: captures %v, error %v", made[w.ID], err)
	}
	if len(node) == 0 || (<-node).Type != "task" {
		t.Fatal("retry did not dispatch the capture")
	}
	audit, err := store.AuditLog(ctx, nil, 0, 10, capture.ID, w.Requester)
	if err != nil || len(audit) != 1 || audit[0].Action != "capture.trigger" || !bytes.Contains(lines.Bytes(), []byte(capture.ID)) {
		t.Fatalf("retry audit: %v, %v", audit, err)
	}
}

func TestFailedAutomaticApprovalRollsBackCaptureAndRequestAudit(t *testing.T) {
	ctx := t.Context()
	store := storeAcceptingOnlyRequestAudits(t)
	var lines bytes.Buffer
	store.AuditTo(&lines)
	hints := 0
	store.audited = func() { hints++ }
	h := Hub{Config: Config{Store: store, Retention: time.Hour, AllowSelfApproval: true}, agents: newAgents()}
	request := api.CaptureRequest{Cluster: uuid.NewString(), Recordings: []api.Recording{{Kind: api.KindCoredump}}}
	user := User{Name: uuid.NewString(), Admin: true}
	defer store.db.Exec(ctx, "DELETE FROM captures WHERE requester=$1", user.Name)
	node := h.agents.connect(request.Cluster, "node", "")
	if _, err := h.record(ctx, user, request, []api.Pod{{Name: "pod", Node: "node"}}, "capture.request", ""); err == nil {
		t.Fatal("expected the approval audit to fail")
	}
	var captures, entries int
	if err := store.db.QueryRow(ctx, "SELECT (SELECT count(*) FROM captures WHERE requester=$1), (SELECT count(*) FROM audit WHERE actor=$1)", user.Name).Scan(&captures, &entries); err != nil {
		t.Fatal(err)
	}
	if captures != 0 || entries != 0 || hints != 0 || lines.Len() != 0 || len(node) != 0 {
		t.Fatalf("failed approval left %d captures, %d audit entries, %d hints, %d log bytes and %d agent commands", captures, entries, hints, lines.Len(), len(node))
	}
}
