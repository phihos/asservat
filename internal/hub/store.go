package hub

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"asservat.local/asservat/internal/api"
)

//go:embed schema.sql
var schema string

// Store is the hub's PostgreSQL state.
type Store struct {
	db *pgxpool.Pool
	// audit is where every entry of the audit log is also written, as a
	// line of JSON; nil for nowhere (AuditTo).
	audit   io.Writer
	auditMu sync.Mutex
	// audited is called after every entry of the audit log, if set.
	audited func()
}

var ErrNotFound = errors.New("not found")

func OpenStore(ctx context.Context, dsn string) (*Store, error) {
	db, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(ctx, schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() { s.db.Close() }

// AuditTo has every entry of the audit log written to w as well, one line
// of JSON each: for an installation whose logs go to a SIEM, which so gets
// the audit log without credentials of the hub. Call it before the store
// is used.
func (s *Store) AuditTo(w io.Writer) { s.audit = w }

// Marshal database parameters as JSON. Without a prepared statement pgx
// infers the PostgreSQL type from the Go type and sends []byte as bytea.
func postgresJSON(v any) (json.RawMessage, error) { return json.Marshal(v) }

// auditCommitted finishes the audit write for a change that PostgreSQL has
// already committed, even if the request ends before the entry is written.
func (s *Store) auditCommitted(ctx context.Context, actor, action, capture string, detail any) error {
	return s.Audit(context.WithoutCancel(ctx), actor, action, capture, detail)
}

func (s *Store) Audit(ctx context.Context, actor, action, capture string, detail any) error {
	entry, err := insertAudit(ctx, s.db, actor, action, capture, detail)
	if err == nil {
		s.publishAudit(entry)
	}
	return err
}

type storeQueries interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

func insertAudit(ctx context.Context, db storeQueries, actor, action, capture string, detail any) (AuditEntry, error) {
	b, err := postgresJSON(detail)
	if err != nil {
		return AuditEntry{}, err
	}
	e := AuditEntry{Actor: actor, Action: action, Detail: b}
	if capture != "" {
		e.Capture = &capture
	}
	// With the capture's number, as the log shows the entry while the capture exists.
	err = db.QueryRow(ctx, `WITH a AS (INSERT INTO audit(actor, action, capture_id, detail) VALUES ($1,$2,nullif($3,'')::uuid,$4) RETURNING id, at, capture_id)
 SELECT a.id, a.at, c.number FROM a LEFT JOIN captures c ON c.id = a.capture_id`, actor, action, capture, b).Scan(&e.ID, &e.At, &e.Number)
	return e, err
}

// Publish only committed entries to the live audit view and the output log.
func (s *Store) publishAudit(e AuditEntry) {
	if s.audited != nil {
		s.audited()
	}
	if s.audit == nil {
		return
	}
	// The entry as the API returns it, marked as what it is among the other lines of a log.
	line, _ := json.Marshal(struct {
		Log string `json:"log"`
		AuditEntry
	}{"audit", e})
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	// The entry is in the database: a line that cannot be written does not
	// undo what was done, and is said where the other output goes.
	if _, err := s.audit.Write(append(line, '\n')); err != nil {
		slog.Error("audit line not written", "id", e.ID, "error", err)
	}
}

type AuditEntry struct {
	// ID tells entries of one moment apart: with At it is where a page ends.
	ID      int64     `json:"id"`
	At      time.Time `json:"at"`
	Actor   string    `json:"actor"`
	Action  string    `json:"action"`
	Capture *string   `json:"capture,omitempty"`
	// Number is the capture's, while the capture exists.
	Number *int64          `json:"number,omitempty"`
	Detail json.RawMessage `json:"detail,omitempty"`
}

// AuditLog returns up to limit entries older than before, newest first.
// Of the entries of the moment before itself it returns those with an ID
// below beforeID, so that a page begins where the last one ended.
//
// capture and actor narrow it, each where it is not empty: to what was done
// with one capture, to what one person did.
func (s *Store) AuditLog(ctx context.Context, before *time.Time, beforeID int64, limit int, capture, actor string) ([]AuditEntry, error) {
	rows, err := s.db.Query(ctx, `SELECT a.id, a.at, a.actor, a.action, a.capture_id::text, c.number, a.detail FROM audit a LEFT JOIN captures c ON c.id = a.capture_id
 WHERE (a.at, a.id) < (coalesce($1::timestamptz, 'infinity'), $2) AND ($4 = '' OR a.capture_id = NULLIF($4, '')::uuid) AND ($5 = '' OR a.actor = $5) ORDER BY a.at DESC, a.id DESC LIMIT $3`, before, beforeID, limit, capture, actor)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (AuditEntry, error) {
		var e AuditEntry
		return e, r.Scan(&e.ID, &e.At, &e.Actor, &e.Action, &e.Capture, &e.Number, &e.Detail)
	})
}

// KeepWatches deletes the watches of clusters that are no longer configured.
func (s *Store) KeepWatches(ctx context.Context, clusters []string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM watches WHERE NOT cluster = ANY($1)`, clusters)
	return err
}

func (s *Store) CreateCapture(ctx context.Context, c api.Capture, retention time.Duration) error {
	return insertCapture(ctx, s.db, c, retention)
}

func insertCapture(ctx context.Context, db storeQueries, c api.Capture, retention time.Duration) error {
	spec, _ := postgresJSON(c.CaptureRequest)
	pods := make([]string, len(c.Tasks))
	nodes := make([]string, len(c.Tasks))
	states := make([]string, len(c.Tasks))
	for i, t := range c.Tasks {
		pods[i], nodes[i], states[i] = t.Pod, t.Node, t.State
	}
	_, err := db.Exec(ctx, `WITH capture AS (
 INSERT INTO captures(id, requester, cluster, request, sensitive, state, approver, expires_at, approvals)
 VALUES ($1,$2,$3,$4,$5,$6,$7,now()+$8::interval,$9) RETURNING id
) INSERT INTO tasks(capture_id, pod, node, state)
 SELECT capture.id, task.pod, task.node, task.state FROM capture
 CROSS JOIN unnest($10::text[], $11::text[], $12::text[]) AS task(pod, node, state)`,
		c.ID, c.Requester, c.Cluster, spec, c.Sensitive, c.State, c.Approver, retention, names(c.Approvals), pods, nodes, states)
	return err
}

// Commit the watch slot, capture, tasks and audit together before dispatch.
func (s *Store) recordCapture(ctx context.Context, c api.Capture, retention time.Duration, eventKey string, ownApproval bool) (api.Capture, bool, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return api.Capture{}, false, err
	}
	finish := context.WithoutCancel(ctx)
	defer tx.Rollback(finish)
	action := "capture.request"
	endedWatch := false
	if c.Watch != "" {
		action = "capture.trigger"
		endedWatch, err = countTrigger(ctx, tx, c.Watch, eventKey)
		if err != nil {
			return api.Capture{}, false, err
		}
	}
	// Once insertion starts, a disconnect must let the hub learn the outcome
	// and deliver any committed work to agents.
	ctx = finish
	if endedWatch {
		if _, err := tx.Exec(ctx, `DELETE FROM watches WHERE id = $1`, c.Watch); err != nil {
			return api.Capture{}, false, err
		}
	}
	if err := insertCapture(ctx, tx, c, retention); err != nil {
		return api.Capture{}, false, err
	}
	entry, err := insertAudit(ctx, tx, c.Requester, action, c.ID, c.CaptureRequest)
	if err != nil {
		return api.Capture{}, false, err
	}
	entries := []AuditEntry{entry}
	if ownApproval {
		approval, err := insertAudit(ctx, tx, c.Requester, "capture.approve", c.ID, map[string]bool{"own": true})
		if err != nil {
			return api.Capture{}, false, err
		}
		entries = append(entries, approval)
	}
	created, err := readCapture(ctx, tx, c.ID)
	if err != nil {
		return api.Capture{}, false, err
	}
	if err := s.commitAudits(ctx, tx, entries...); err != nil {
		return api.Capture{}, false, err
	}
	return created, endedWatch, nil
}

const captureColumns = `c.id::text, c.number, c.requester, c.request, c.sensitive, c.state, c.message, c.approver, c.created_at, c.finished_at, c.expires_at, c.stopped_at, c.shared, c.approvals, c.kept_by, c.kept_reason,
 coalesce((SELECT json_agg(json_build_object('pod', pod, 'node', node, 'state', state, 'message', message, 'recordings', recordings) ORDER BY pod) FROM tasks WHERE capture_id = c.id), '[]'),
 coalesce((SELECT json_agg(json_build_object('name', name, 'size', size, 'sha256', sha256, 'stored', CASE WHEN packed THEN stored ELSE 0 END) ORDER BY name) FROM artifacts WHERE capture_id = c.id), '[]')`

func scanCapture(r pgx.CollectableRow) (api.Capture, error) {
	var c api.Capture
	var request, tasks, artifacts []byte
	if err := r.Scan(&c.ID, &c.Number, &c.Requester, &request, &c.Sensitive, &c.State, &c.Message, &c.Approver, &c.CreatedAt, &c.FinishedAt, &c.ExpiresAt, &c.StoppedAt, &c.Shared, &c.Approvals, &c.KeptBy, &c.KeptReason, &tasks, &artifacts); err != nil {
		return c, err
	}
	if err := json.Unmarshal(request, &c.CaptureRequest); err != nil {
		return c, err
	}
	c.Normalize() // rows from before a request could hold several recordings
	if err := json.Unmarshal(tasks, &c.Tasks); err != nil {
		return c, err
	}
	if err := json.Unmarshal(artifacts, &c.Artifacts); err != nil {
		return c, err
	}
	for i, a := range c.Artifacts {
		c.Artifacts[i].Viewer, c.Artifacts[i].Recording = api.ViewerOf(a.Name), api.RecordingOf(a.Name)
	}
	return c, nil
}

// TaskOf returns what an agent's report or upload for a pod of a capture
// needs of the capture: its request and state, and whether the pod is one
// of its tasks. It reads no other task and no file's record: a capture has
// a task and files for every pod, each pod reports several times, and
// reading all of them for each report took time and memory by the square
// of the pods (measured with 2,000: 39 seconds of the hub's processor and
// 2 GiB for one capture).
func (s *Store) TaskOf(ctx context.Context, id, pod string) (reported, error) {
	c := reported{}
	var request []byte
	err := s.db.QueryRow(ctx, `SELECT c.id::text, c.request, c.state, EXISTS (SELECT 1 FROM tasks WHERE capture_id = c.id AND pod = $2)
 FROM captures c WHERE c.id = $1::uuid`, id, pod).Scan(&c.ID, &request, &c.State, &c.Task)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrNotFound
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(request, &c.Request); err != nil {
		return c, err
	}
	c.Request.Normalize()
	return c, nil
}

// reported is what the hub reads of a capture when an agent reports on a
// pod of it or sends a file: no more than these.
type reported struct {
	ID      string
	Request api.CaptureRequest
	State   string
	// Task tells whether the pod is one of the capture's.
	Task bool
}

func (s *Store) Capture(ctx context.Context, id string) (api.Capture, error) {
	return readCapture(ctx, s.db, id)
}

func readCapture(ctx context.Context, db storeQueries, id string) (api.Capture, error) {
	rows, err := db.Query(ctx, `SELECT `+captureColumns+` FROM captures c WHERE c.id = $1::uuid`, id)
	if err != nil {
		return api.Capture{}, err
	}
	c, err := pgx.CollectExactlyOneRow(rows, scanCapture)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// The console's capture list and its active count have the same scope.
// Bind the requester and the paired cluster and namespace arrays first in both.
const visibleCaptures = `($1 = '' OR c.requester = $1
  OR c.shared AND (c.cluster, c.request->>'namespace') IN (SELECT * FROM unnest($2::text[], $3::text[])))`
const activeCapture = `c.state IN ('PendingApproval', 'Queued', 'Running')`

func placeColumns(shared []Place) ([]string, []string) {
	clusters, namespaces := make([]string, len(shared)), make([]string, len(shared))
	for i, p := range shared {
		clusters[i], namespaces[i] = p.Cluster, p.Namespace
	}
	return clusters, namespaces
}

// Captures lists captures before the given (time, number) pair, newest first. An
// empty requester lists everyone's.
//
// With words, only the captures in which every one of them is found: in
// the number, the cluster, namespace and workload, the requester, the
// reason, the state, a kind of evidence by its ID or its name (also of a
// request in the short form, with its one kind at the top), or a pod.
// They are looked for among all captures, not among those of a page: it is
// a scan of the table, which holds what the retention leaves.
//
// With active set, only those in progress (true) or those that have ended
// (false).
func (s *Store) Captures(ctx context.Context, requester string, shared []Place, before *time.Time, beforeNumber int64, limit int, words []string, active *bool) ([]api.Capture, error) {
	clusters, namespaces := placeColumns(shared)
	var kinds, names []string
	if len(words) > 0 {
		kinds = make([]string, 0, len(api.KindNames))
		names = make([]string, 0, len(api.KindNames))
		for kind, name := range api.KindNames {
			kinds, names = append(kinds, kind), append(names, name)
		}
	}
	lower := make([]string, len(words))
	for i, w := range words {
		lower[i] = strings.ToLower(w)
	}
	rows, err := s.db.Query(ctx, `SELECT `+captureColumns+` FROM captures c WHERE `+visibleCaptures+`
 AND (c.created_at, c.number) < (coalesce($4::timestamptz, 'infinity'), $10)
 AND ($9::boolean IS NULL OR (`+activeCapture+`) = $9)
 AND (cardinality($6::text[]) = 0 OR NOT EXISTS (
   SELECT 1 FROM (SELECT lower(concat_ws(' ',
   lpad(c.number::text, greatest(4, length(c.number::text)), '0'), c.cluster, c.request->>'namespace', c.request->>'workload', c.requester, c.request->>'reason', c.state,
   CASE WHEN c.state = 'PendingApproval' THEN 'Awaiting approval' END,
   (SELECT string_agg(concat_ws(' ', r->>'kind', k.name), ' ') FROM jsonb_array_elements(
      CASE WHEN jsonb_typeof(c.request->'recordings') = 'array' THEN c.request->'recordings'
           ELSE jsonb_build_array(jsonb_build_object('kind', c.request->>'kind')) END) r
     LEFT JOIN unnest($7::text[], $8::text[]) k(kind, name) ON k.kind = r->>'kind'),
   (SELECT string_agg(t.pod, ' ') FROM tasks t WHERE t.capture_id = c.id))) AS haystack
     OFFSET 0) searchable -- Keep PostgreSQL from rebuilding this text for each word.
   CROSS JOIN unnest($6::text[]) word WHERE position(word IN haystack) = 0))
 ORDER BY c.created_at DESC, c.number DESC LIMIT $5`, requester, clusters, namespaces, before, limit, lower, kinds, names, active, beforeNumber)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCapture)
}

// Counts is how much the hub holds, for its metrics.
type Counts struct {
	States []struct {
		State string
		Count int64
	}
	Watches, Files, Bytes int64
	// Waiting is how many requests, captures and watches, await approval,
	// and WaitingSeconds for how long the oldest of them has.
	Waiting, WaitingSeconds int64
}

// Counts counts captures by state, watches, stored files and what awaits approval.
func (s *Store) Counts(ctx context.Context) (Counts, error) {
	var c Counts
	rows, err := s.db.Query(ctx, `SELECT state, count(*) FROM captures GROUP BY state ORDER BY state`)
	if err != nil {
		return c, err
	}
	if c.States, err = pgx.CollectRows(rows, pgx.RowToStructByPos[struct {
		State string
		Count int64
	}]); err != nil {
		return c, err
	}
	if err = s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM watches WHERE denied_by = ''), count(*), coalesce(sum(coalesce(stored, size)), 0) FROM artifacts`).Scan(&c.Watches, &c.Files, &c.Bytes); err != nil {
		return c, err
	}
	err = s.db.QueryRow(ctx, `SELECT count(*), coalesce(extract(epoch FROM now() - min(created_at)), 0)::bigint FROM (
 SELECT created_at FROM captures WHERE state = 'PendingApproval' UNION ALL SELECT created_at FROM watches WHERE sensitive AND approver = '' AND denied_by = '') waiting`).Scan(&c.Waiting, &c.WaitingSeconds)
	return c, err
}

// Place is a namespace of a cluster.
type Place struct{ Cluster, Namespace string }

// SharedPlaces lists the namespaces that hold shared captures of others
// than the requester, within the requested capture state filter.
func (s *Store) SharedPlaces(ctx context.Context, requester string, active *bool) ([]Place, error) {
	rows, err := s.db.Query(ctx, `SELECT DISTINCT c.cluster, c.request->>'namespace' FROM captures c WHERE c.shared AND c.requester <> $1
 AND ($2::boolean IS NULL OR (`+activeCapture+`) = $2)`, requester, active)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Place])
}

// Share changes the capture's visibility and records who changed it.
func (s *Store) Share(ctx context.Context, id string, shared bool, actor string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE captures SET shared = $2 WHERE id = $1::uuid`, id, shared)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	action := "capture.share"
	if !shared {
		action = "capture.unshare"
	}
	return s.commitAudited(ctx, tx, actor, action, id, nil)
}

// SetHold changes the retention deadline and records who changed it. A zero
// duration releases the hold and restores the capture's original deadline.
func (s *Store) SetHold(ctx context.Context, id string, duration time.Duration, by, reason string) (time.Time, error) {
	var expires time.Time
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return expires, err
	}
	defer tx.Rollback(ctx)
	action := "capture.release"
	var detail any
	if duration == 0 {
		err = tx.QueryRow(ctx, `UPDATE captures SET expires_at = kept_from, kept_from = NULL, kept_by = '', kept_reason = '' WHERE id = $1::uuid AND kept_from IS NOT NULL RETURNING expires_at`, id).Scan(&expires)
	} else {
		action = "capture.keep"
		err = tx.QueryRow(ctx, `UPDATE captures SET kept_from = coalesce(kept_from, expires_at), expires_at = now() + $2::interval, kept_by = $3, kept_reason = $4
 WHERE id = $1::uuid AND state NOT IN ('PendingApproval','Queued','Running') RETURNING expires_at`, id, duration, by, reason).Scan(&expires)
		detail = map[string]any{"reason": reason, "until": expires.UTC().Format(time.RFC3339)}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return expires, ErrNotFound
	}
	if err != nil {
		return expires, err
	}
	return expires, s.commitAudited(ctx, tx, by, action, id, detail)
}

// names is a list of names as the database takes it: never NULL.
func names(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// approved is what an approval makes of the columns of a request that
// needs so many: the approver's name joins those who approved, and with
// the last of them approver names them all.
const approved = `approvals = approvals || ARRAY[$2::text],
 approver = CASE WHEN cardinality(approvals) + 1 >= $3 THEN array_to_string(approvals || ARRAY[$2::text], ', ') ELSE '' END`

// Decide returns the state written by this decision. An empty state means
// the capture was already decided or this person already approved it.
func (s *Store) Decide(ctx context.Context, id, approver, state string, needed int, why string) (string, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	var result string
	if state == api.StateDenied {
		err = tx.QueryRow(ctx, `UPDATE captures SET state = 'Denied', approver = $2, message = $3, finished_at = now() WHERE id = $1::uuid AND state = 'PendingApproval' RETURNING state`, id, approver, why).Scan(&result)
	} else {
		err = tx.QueryRow(ctx, `UPDATE captures SET `+approved+`,
 state = CASE WHEN cardinality(approvals) + 1 >= $3 THEN $4 ELSE state END
 WHERE id = $1::uuid AND state = 'PendingApproval' AND NOT ($2 = ANY(approvals)) RETURNING state`, id, approver, needed, state).Scan(&result)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	action := "capture.approve"
	var detail any
	if result == api.StateDenied {
		if _, err := tx.Exec(ctx, `UPDATE tasks SET state = 'Cancelled' WHERE capture_id = $1::uuid`, id); err != nil {
			return "", err
		}
		action = "capture.deny"
		if why != "" {
			detail = map[string]string{"why": why}
		}
	}
	if err := s.commitAudited(ctx, tx, approver, action, id, detail); err != nil {
		return "", err
	}
	return result, nil
}

// Once a decision has been written, finish its audit and commit even if the
// caller disconnects. Live consumers can then read the committed decision.
func (s *Store) commitAudited(ctx context.Context, tx pgx.Tx, actor, action, capture string, detail any) error {
	finish := context.WithoutCancel(ctx)
	entry, err := insertAudit(finish, tx, actor, action, capture, detail)
	if err != nil {
		return err
	}
	return s.commitAudits(finish, tx, entry)
}

// Publish audit entries in insertion order, once their changes are durable.
func (s *Store) commitAudits(ctx context.Context, tx pgx.Tx, entries ...AuditEntry) error {
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	for _, entry := range entries {
		s.publishAudit(entry)
	}
	return nil
}

// Cancel ends a capture that has not finished and returns whether it did.
func (s *Store) Cancel(ctx context.Context, id, actor string) (bool, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE captures SET state = 'Cancelled', finished_at = now() WHERE id = $1::uuid AND state IN ('PendingApproval','Queued','Running')`, id)
	if err != nil || tag.RowsAffected() == 0 {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE tasks SET state = 'Cancelled' WHERE capture_id = $1::uuid AND state IN ('Queued','Running')`, id); err != nil {
		return false, err
	}
	err = s.commitAudited(ctx, tx, actor, "capture.cancel", id, nil)
	return err == nil, err
}

// Stop marks a running capture as stopped, so that tasks which reach their
// agent later know it too. It reports false if the capture does not run.
func (s *Store) Stop(ctx context.Context, id string) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE captures SET stopped_at = coalesce(stopped_at, now()) WHERE id = $1::uuid AND state = 'Running'`, id)
	return tag.RowsAffected() == 1, err
}

// Running returns captures whose agents have yet to finish, including those asked to stop.
func (s *Store) Running(ctx context.Context) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT id::text FROM captures WHERE state = 'Running'`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// DrainingCaptures counts captures with unfinished work on a connected node.
// The cluster and node arrays describe pairs: node names can repeat across clusters.
func (s *Store) DrainingCaptures(ctx context.Context, ids, clusters, nodes []string) (int, error) {
	if len(nodes) == 0 {
		return 0, nil
	}
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM captures c WHERE c.id = ANY($1::text[]::uuid[]) AND c.state = 'Running'
 AND EXISTS (SELECT 1 FROM tasks t WHERE t.capture_id = c.id AND t.state IN ('Queued','Running')
 AND (c.cluster, t.node) IN (SELECT * FROM unnest($2::text[], $3::text[])))`, ids, clusters, nodes).Scan(&n)
	return n, err
}

// SetTask records an agent's report and derives the capture's state from its
// tasks: Running while any task runs, then Completed if at least one task
// completed, otherwise Failed.
func (s *Store) SetTask(ctx context.Context, id string, st api.TaskStatus) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Reports of several pods serialize on the capture row, so each one sees
	// the others' task states when it derives the capture's state.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM captures WHERE id = $1::uuid FOR UPDATE`, id); err != nil {
		return err
	}
	var stored []byte
	err = tx.QueryRow(ctx, `UPDATE tasks SET state = $3, message = $4 WHERE capture_id = $1::uuid AND pod = $2 AND state IN ('Queued','Running') RETURNING recordings`, id, st.Pod, st.State, st.Message).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	open := st.State == api.StateRunning || st.State == api.StateQueued
	if st.Recordings != nil || !open {
		var before []api.RecordingStatus
		if err := json.Unmarshal(stored, &before); err != nil {
			return err
		}
		if updated := recordingProgress(st, before); updated != nil {
			progress, err := postgresJSON(updated)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE tasks SET recordings = $3 WHERE capture_id = $1::uuid AND pod = $2`, id, st.Pod, progress); err != nil {
				return err
			}
		}
	}
	// A queued or running report already tells us the capture is open.
	// When this task ends, check for another open task before counting
	// the final outcomes. The capture row stays locked throughout.
	if !open {
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tasks WHERE capture_id = $1::uuid AND state IN ('Queued','Running'))`, id).Scan(&open); err != nil {
			return err
		}
	}
	if open {
		if _, err := tx.Exec(ctx, `UPDATE captures SET state = 'Running', message = '' WHERE id = $1::uuid AND (state = 'Queued' OR state = 'Running' AND message <> '')`, id); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if _, err := tx.Exec(ctx, `UPDATE captures c SET
  state = CASE WHEN t.completed > 0 THEN 'Completed' ELSE 'Failed' END,
  message = concat_ws('; ',
    CASE WHEN t.failed > 0 THEN t.failed || ' of ' || t.total || ' pods failed' END,
    CASE WHEN r.failed > 0 THEN r.failed || ' of ' || r.total || ' recordings failed' END),
  finished_at = now()
 FROM (SELECT count(*) FILTER (WHERE state = 'Completed') AS completed,
   count(*) FILTER (WHERE state = 'Failed') AS failed, count(*) AS total FROM tasks WHERE capture_id = $1::uuid) t,
  -- The recordings of the pods that delivered: one of them can have failed while the others gave files.
  (SELECT count(*) FILTER (WHERE rec->>'state' = 'Failed') AS failed, count(*) AS total
   FROM tasks, jsonb_array_elements(recordings) rec WHERE capture_id = $1::uuid AND tasks.state = 'Completed') r
 WHERE c.id = $1::uuid AND c.state IN ('Queued','Running')`, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// recordingProgress merges a recording report with the starts the hub observed.
// A terminal task report can omit recordings, for example when an agent restarts.
// In that case only its unfinished recordings change. Nil means no update.
func recordingProgress(st api.TaskStatus, before []api.RecordingStatus) []api.RecordingStatus {
	if st.Recordings != nil {
		now := time.Now()
		for i := range st.Recordings {
			rec := &st.Recordings[i]
			rec.StartedAt = nil
			for _, prev := range before {
				if prev.Kind == rec.Kind {
					rec.StartedAt = prev.StartedAt
				}
			}
			if rec.StartedAt == nil && rec.State != api.StateWaiting {
				rec.StartedAt = &now
			}
		}
		return st.Recordings
	}

	var updated []api.RecordingStatus
	for i, rec := range before {
		if rec.State == api.StateRunning || rec.State == api.StateWaiting {
			before[i].State = api.StateFailed
			before[i].Message = cmp.Or(st.Message, "ended with its task")
			updated = before
		}
	}
	return updated
}

// OpenTasks returns a node's tasks that are approved and have not finished,
// for delivery when its agent connects. A task that had already started is
// marked so: its agent either still runs it or lost it in a restart.
func (s *Store) OpenTasks(ctx context.Context, cluster, node string) ([]api.Command, error) {
	rows, err := s.db.Query(ctx, `SELECT c.id::text, t.pod, t.state = 'Running', c.stopped_at IS NOT NULL, c.request FROM tasks t JOIN captures c ON c.id = t.capture_id
 WHERE c.cluster = $1 AND t.node = $2 AND t.state IN ('Queued','Running') AND c.state IN ('Queued','Running')`, cluster, node)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (api.Command, error) {
		cmd := api.Command{Type: "task", Task: &api.TaskAssignment{}}
		var request []byte
		if err := r.Scan(&cmd.ID, &cmd.Task.Pod, &cmd.Task.Started, &cmd.Task.Stopped, &request); err != nil {
			return cmd, err
		}
		if err := json.Unmarshal(request, &cmd.Task.Request); err != nil {
			return cmd, err
		}
		cmd.Task.Request.Normalize()
		return cmd, nil
	})
}

type storedArtifact struct {
	api.Artifact
	Blob string
	Key  []byte
	// Packed tells that the blob holds the file without its holes (see
	// the package holes): it is unpacked for whoever reads it.
	Packed bool
}

// stored is what the file takes of the store, before encryption: what a
// packed file was sent as, and of the others their size.
func (a storedArtifact) stored() int64 {
	if a.Packed {
		return a.Stored
	}
	return a.Size
}

// AddArtifact records a stored file of a capture that is still open. It
// reports false when the capture has ended, is gone, or already has the name.
func (s *Store) AddArtifact(ctx context.Context, capture string, a storedArtifact) (bool, error) {
	tag, err := s.db.Exec(ctx, `INSERT INTO artifacts(capture_id, name, size, sha256, blob, wrapped_key, packed, stored)
 SELECT id, $2, $3, $4, $5, $6, $7, $8 FROM captures WHERE id = $1::uuid AND state IN ('Queued','Running') FOR SHARE
 ON CONFLICT (capture_id, name) DO NOTHING`, capture, a.Name, a.Size, a.SHA256, a.Blob, a.Key, a.Packed, a.stored())
	return tag.RowsAffected() == 1, err
}

// ReplaceArtifact records a stored file of a capture in place of the one
// of its name, if there is one, whose blob it returns to delete. It
// reports false when the capture is gone.
func (s *Store) ReplaceArtifact(ctx context.Context, capture string, a storedArtifact) (old string, replaced bool, err error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback(ctx)
	// The row lock keeps the capture from being deleted meanwhile.
	if tag, err := tx.Exec(ctx, `SELECT 1 FROM captures WHERE id = $1::uuid FOR SHARE`, capture); err != nil || tag.RowsAffected() == 0 {
		return "", false, err
	}
	if err := tx.QueryRow(ctx, `DELETE FROM artifacts WHERE capture_id = $1::uuid AND name = $2 RETURNING blob`, capture, a.Name).Scan(&old); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO artifacts(capture_id, name, size, sha256, blob, wrapped_key, packed, stored) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8)`, capture, a.Name, a.Size, a.SHA256, a.Blob, a.Key, a.Packed, a.stored()); err != nil {
		return "", false, err
	}
	return old, true, tx.Commit(ctx)
}

// captureForFile reads the access rules' inputs and the recording options
// without aggregating the other files or pod tasks.
func (s *Store) captureForFile(ctx context.Context, id string) (api.Capture, error) {
	var c api.Capture
	err := s.db.QueryRow(ctx, `SELECT id::text, requester, state, shared, request, number, created_at FROM captures WHERE id = $1::uuid`, id).
		Scan(&c.ID, &c.Requester, &c.State, &c.Shared, &c.CaptureRequest, &c.Number, &c.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrNotFound
	}
	c.Normalize()
	return c, err
}

const storedArtifactColumns = `name, size, sha256, blob, wrapped_key, packed`

func scanStoredArtifact[R pgx.Row](row R) (storedArtifact, error) {
	var a storedArtifact
	err := row.Scan(&a.Name, &a.Size, &a.SHA256, &a.Blob, &a.Key, &a.Packed)
	return a, err
}

func (s *Store) Artifact(ctx context.Context, capture, name string) (storedArtifact, error) {
	a, err := scanStoredArtifact(s.db.QueryRow(ctx, `SELECT `+storedArtifactColumns+` FROM artifacts WHERE capture_id = $1::uuid AND name = $2`, capture, name))
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

func (s *Store) archiveArtifacts(ctx context.Context, capture string) ([]storedArtifact, error) {
	rows, err := s.db.Query(ctx, `SELECT `+storedArtifactColumns+` FROM artifacts WHERE capture_id = $1::uuid ORDER BY name`, capture)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanStoredArtifact[pgx.CollectableRow])
}

// DeleteCapture removes a capture and returns the blobs to delete.
func (s *Store) DeleteCapture(ctx context.Context, id string) ([]string, error) {
	deleted, err := s.deleteCapture(ctx, id, "", "")
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return deleted.blobs, err
}

type deletedCapture struct {
	cluster      string
	nodes, blobs []string
}

func (s *Store) deleteCapture(ctx context.Context, id, actor, action string) (deletedCapture, error) {
	var deleted deletedCapture
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return deletedCapture{}, err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	// The row lock waits for uploads that are recording an artifact, so the
	// list below is complete; later ones find no capture and delete their blob.
	// Expiry normally removes finished captures. Only an expiry with open work
	// needs node names; a user deletion cancels on all of the capture's nodes.
	err = tx.QueryRow(ctx, `SELECT cluster, CASE WHEN NOT $2 OR state IN ('Queued','Running') THEN
 ARRAY(SELECT DISTINCT node FROM tasks WHERE capture_id = c.id AND (NOT $2 OR state IN ('Queued','Running'))) END
 FROM captures c WHERE id = $1::uuid AND (NOT $2::boolean OR expires_at <= now()) FOR UPDATE`, id, action == expireAction).Scan(&deleted.cluster, &deleted.nodes)
	if errors.Is(err, pgx.ErrNoRows) {
		return deletedCapture{}, ErrNotFound
	}
	if err != nil {
		return deletedCapture{}, err
	}
	rows, err := tx.Query(ctx, `SELECT blob FROM artifacts WHERE capture_id = $1::uuid`, id)
	if err != nil {
		return deletedCapture{}, err
	}
	deleted.blobs, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return deletedCapture{}, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM captures WHERE id = $1::uuid`, id); err != nil {
		return deletedCapture{}, err
	}
	// Once the delete is ready, learn whether it committed so the caller
	// can remove its blobs even if the client disconnects during commit.
	if action != "" {
		err = s.commitAudited(ctx, tx, actor, action, id, nil)
	} else {
		err = tx.Commit(context.WithoutCancel(ctx))
	}
	return deleted, err
}

// Expired returns the captures due by the database's clock and the local
// wakeup for the next expiry, if any.
func (s *Store) Expired(ctx context.Context) (ids []string, next *time.Time, err error) {
	// Schedule the wakeup first. A capture coming due between these reads
	// will be selected below or already have a wakeup scheduled for it.
	scanStart := time.Now()
	var databaseNow time.Time
	err = s.db.QueryRow(ctx, `SELECT now(), min(expires_at) FROM captures WHERE expires_at > now()`).Scan(&databaseNow, &next)
	if err != nil {
		return nil, nil, err
	}
	if next != nil {
		// Expiry is checked by PostgreSQL. Carry its remaining interval onto
		// the hub's monotonic clock so clock skew does not delay or spin the timer.
		*next = scanStart.Add(next.Sub(databaseNow))
	}
	rows, err := s.db.Query(ctx, `SELECT id::text FROM captures WHERE expires_at <= now()`)
	if err != nil {
		return nil, nil, err
	}
	ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
	return ids, next, err
}

// CreateWatch inserts the watch and sets its database creation time.
func (s *Store) CreateWatch(ctx context.Context, w *api.Watch, groups []string) error {
	return insertWatch(ctx, s.db, w, groups)
}

func insertWatch(ctx context.Context, db storeQueries, w *api.Watch, groups []string) error {
	request, _ := postgresJSON(w.CaptureRequest)
	g, _ := postgresJSON(groups)
	condition, _ := postgresJSON(w.When)
	return db.QueryRow(ctx, `INSERT INTO watches(id, requester, groups, cluster, request, selector, remaining, sensitive, approver, condition, before_seconds, approvals) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING created_at`,
		w.ID, w.Requester, g, w.Cluster, request, w.Selector, w.Remaining, w.Sensitive, w.Approver, condition, w.BeforeSeconds, names(w.Approvals)).Scan(&w.CreatedAt)
}

func (s *Store) createAuditedWatch(ctx context.Context, w *api.Watch, groups []string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := insertWatch(ctx, tx, w, groups); err != nil {
		return err
	}
	finish := context.WithoutCancel(ctx)
	entry, err := insertAudit(finish, tx, w.Requester, "watch.create", "", w)
	if err != nil {
		return err
	}
	entries := []AuditEntry{entry}
	if len(w.Approvals) > 0 {
		approval, err := insertAudit(finish, tx, w.Requester, "watch.approve", "", map[string]any{"id": w.ID, "own": true})
		if err != nil {
			return err
		}
		entries = append(entries, approval)
	}
	return s.commitAudits(finish, tx, entries...)
}

const watchColumns = `id::text, requester, groups, request, selector, remaining, created_at, sensitive, approver, condition, before_seconds, approvals, denied_by, denied_reason`

// scanWatch also returns the groups of the user who created the watch.
func scanWatch(r pgx.Row) (api.Watch, []string, error) {
	var w api.Watch
	var groups []string
	var request, g, condition []byte
	if err := r.Scan(&w.ID, &w.Requester, &g, &request, &w.Selector, &w.Remaining, &w.CreatedAt, &w.Sensitive, &w.Approver, &condition, &w.BeforeSeconds, &w.Approvals, &w.DeniedBy, &w.DeniedReason); err != nil {
		return w, nil, err
	}
	if err := json.Unmarshal(condition, &w.When); err != nil {
		return w, nil, err
	}
	if err := json.Unmarshal(g, &groups); err != nil {
		return w, nil, err
	}
	if err := json.Unmarshal(request, &w.CaptureRequest); err != nil {
		return w, nil, err
	}
	w.Normalize()
	return w, groups, nil
}

// Watches lists a requester's watches, or everyone's for an empty requester,
// newest first.
func (s *Store) Watches(ctx context.Context, requester string) ([]api.Watch, error) {
	return s.watches(ctx, `($1 = '' OR requester = $1)`, requester)
}

const armedWatch = `(NOT sensitive OR approver <> '')`

// A triggerWatch carries the fields used to match a hub-side event. Once a
// watch matches, fire reads its current request and checks its creator's rights.
type triggerWatch struct {
	ID, Cluster, Namespace string
	When                   api.Condition
}

func (s *Store) watchesForCondition(ctx context.Context, kind, cluster string) ([]triggerWatch, error) {
	rows, err := s.db.Query(ctx, `SELECT id::text, cluster, COALESCE(request->>'namespace', ''), condition
 FROM watches WHERE condition->>'kind' = $1 AND `+armedWatch+` AND remaining > 0 AND ($2 = '' OR cluster = $2) ORDER BY created_at DESC`, kind, cluster)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[triggerWatch])
}

// InProgress counts the captures in progress among those of a requester and
// what is shared in the given places, or among all for an empty requester.
func (s *Store) InProgress(ctx context.Context, requester string, shared []Place) (int, error) {
	clusters, namespaces := placeColumns(shared)
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM captures c WHERE `+visibleCaptures+` AND `+activeCapture, requester, clusters, namespaces).Scan(&n)
	return n, err
}

// CapturesOf returns the captures that each of the watches has made, by
// the watch's ID, oldest first, found by the index on the captures that a
// watch made (captures_watch).
func (s *Store) CapturesOf(ctx context.Context, watches []string) (map[string][]api.WatchCapture, error) {
	made := map[string][]api.WatchCapture{}
	if len(watches) == 0 {
		return made, nil
	}
	rows, err := s.db.Query(ctx, `SELECT request->>'watch', id::text, number FROM captures WHERE request ? 'watch' AND request->>'watch' = ANY($1) ORDER BY number`, watches)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var watch string
		var c api.WatchCapture
		if err := rows.Scan(&watch, &c.ID, &c.Number); err != nil {
			return nil, err
		}
		made[watch] = append(made[watch], c)
	}
	return made, rows.Err()
}

// ActiveWatches lists watches that have work for the cluster's agents.
func (s *Store) ActiveWatches(ctx context.Context, cluster string) ([]api.Watch, error) {
	list, err := s.watches(ctx, `cluster = $1 AND `+armedWatch, cluster)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list, func(w api.Watch) bool {
		// The hub detects times and alerts. Nodes only observe their pods
		// in advance when a recording needs a pre-trigger buffer.
		return (w.When.Kind == api.OnTime || w.When.Kind == api.OnAlert) &&
			!slices.ContainsFunc(w.Recordings, api.Recording.Buffers)
	}), nil
}

func (s *Store) watches(ctx context.Context, where, arg string) ([]api.Watch, error) {
	rows, err := s.db.Query(ctx, `SELECT `+watchColumns+` FROM watches WHERE `+where+` AND remaining > 0 ORDER BY created_at DESC`, arg)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (api.Watch, error) {
		w, _, err := scanWatch(r)
		return w, err
	})
}

// Awaiting lists other requesters’ captures and watches that await approval.
func (s *Store) Awaiting(ctx context.Context, user string) ([]api.Capture, []api.Watch, error) {
	rows, err := s.db.Query(ctx, `SELECT `+captureColumns+` FROM captures c WHERE c.state = 'PendingApproval' AND c.requester <> $1 ORDER BY c.created_at`, user)
	if err != nil {
		return nil, nil, err
	}
	captures, err := pgx.CollectRows(rows, scanCapture)
	if err != nil {
		return nil, nil, err
	}
	watches, err := s.watches(ctx, `sensitive AND approver = '' AND denied_by = '' AND requester <> $1`, user)
	return captures, watches, err
}

func (s *Store) Watch(ctx context.Context, id string) (api.Watch, []string, error) {
	w, groups, err := scanWatch(s.db.QueryRow(ctx, `SELECT `+watchColumns+` FROM watches WHERE id = $1::uuid`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return w, nil, ErrNotFound
	}
	return w, groups, err
}

// countTrigger runs in the capture transaction. An event with a key can
// arrive more than once, but consumes a slot only on its first recording.
func countTrigger(ctx context.Context, tx pgx.Tx, id, key string) (bool, error) {
	var remaining int
	var row pgx.Row
	if key == "" {
		row = tx.QueryRow(ctx, `UPDATE watches SET remaining = remaining - 1 WHERE id = $1 AND remaining > 0 RETURNING remaining`, id)
	} else {
		row = tx.QueryRow(ctx, `UPDATE watches SET remaining = remaining - 1, fired = fired || to_jsonb($2::text)
 WHERE id = $1 AND remaining > 0 AND NOT fired ? $2 RETURNING remaining`, id, key)
	}
	err := row.Scan(&remaining)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotFound
	}
	return remaining == 0, err
}

// A nil denial reason means approval. An empty reason is a valid denial.
func (s *Store) decideWatch(ctx context.Context, w *api.Watch, actor string, needed int, denialReason *string) (bool, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	updated := *w
	action := "watch.approve"
	detail := map[string]string{"id": w.ID}
	if denialReason == nil {
		err = tx.QueryRow(ctx, `UPDATE watches SET `+approved+` WHERE id = $1::uuid AND sensitive AND approver = '' AND denied_by = '' AND NOT ($2 = ANY(approvals))
 RETURNING approvals, approver`, w.ID, actor, needed).Scan(&updated.Approvals, &updated.Approver)
	} else {
		action = "watch.deny"
		detail = map[string]string{"id": w.ID, "requester": w.Requester, "cluster": w.Cluster, "namespace": w.Namespace, "workload": w.Workload, "reason": w.Reason, "why": *denialReason}
		err = tx.QueryRow(ctx, `UPDATE watches SET denied_by = $2, denied_reason = $3 WHERE id = $1::uuid AND sensitive AND approver = '' AND denied_by = ''
 RETURNING denied_by, denied_reason`, w.ID, actor, *denialReason).Scan(&updated.DeniedBy, &updated.DeniedReason)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := s.commitAudited(ctx, tx, actor, action, "", detail); err != nil {
		return false, err
	}
	*w = updated
	return true, nil
}

// deleteUserWatch commits the authorized deletion and its audit together,
// then returns the cluster whose agents need the updated watch list.
func (s *Store) deleteUserWatch(ctx context.Context, id string, u User) (string, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	var cluster string
	err = tx.QueryRow(ctx, `DELETE FROM watches WHERE id = $1::uuid AND (requester = $2 OR $3) RETURNING cluster`, id, u.Name, u.Admin).Scan(&cluster)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if err := s.commitAudited(ctx, tx, u.Name, "watch.delete", "", map[string]string{"id": id}); err != nil {
		return "", err
	}
	return cluster, nil
}

func (s *Store) DeleteWatch(ctx context.Context, id string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM watches WHERE id = $1::uuid`, id)
	return err
}
