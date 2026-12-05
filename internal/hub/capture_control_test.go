package hub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"asservat.local/asservat/internal/api"
)

func TestCaptureControlSendsOneCommandPerAffectedNode(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	user := StaticUser{Name: "alice", Token: "synthetic-token"}
	h := Hub{Config: Config{Store: store, Users: []StaticUser{user}}, agents: newAgents()}
	handler := h.Handler()
	a := h.agents.connect("edge", "a", "")
	b := h.agents.connect("edge", "b", "")
	idle := h.agents.connect("edge", "idle", "")
	c := api.Capture{ID: uuid.NewString(), Requester: user.Name, CaptureRequest: api.CaptureRequest{Cluster: "edge"},
		State: api.StateRunning}
	for _, task := range []api.Task{{Pod: "one", Node: "a"}, {Pod: "two", Node: "a"}, {Pod: "three", Node: "b"}} {
		task.State = api.StateRunning
		c.Tasks = append(c.Tasks, task)
	}
	if err := store.CreateCapture(ctx, c, time.Hour); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(ctx, c.ID)
	for _, action := range []struct{ method, suffix, command string }{
		{"POST", "/stop", "stop"}, {"POST", "/cancel", "cancel"}, {"DELETE", "", "cancel"},
	} {
		req := httptest.NewRequest(action.method, "/api/captures/"+c.ID+action.suffix, nil)
		req.Header.Set("Authorization", "Bearer "+user.Token)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != 200 {
			t.Fatalf("%s %s: %d %s", req.Method, req.URL.Path, res.Code, res.Body)
		}
		for node, stream := range map[string]chan api.Command{"a": a, "b": b} {
			if n := len(stream); n != 1 {
				t.Errorf("%s to node %s: got %d commands, want one", action.command, node, n)
			}
			for len(stream) > 0 {
				if cmd := <-stream; cmd.ID != c.ID || cmd.Type != action.command {
					t.Fatalf("unexpected command on node %s: %+v", node, cmd)
				}
			}
		}
		if len(idle) != 0 {
			t.Fatal("sent a command to an uninvolved node")
		}
	}
}

func TestCreateCaptureRollsBackWhenATaskFails(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	c := api.Capture{ID: uuid.NewString(), Requester: "fixture", State: api.StateQueued}
	c.Cluster, c.Kind = "test", api.KindLogs
	task := api.Task{Pod: "example", Node: "node", State: api.StateQueued}
	c.Tasks = []api.Task{task, task}
	defer store.DeleteCapture(ctx, c.ID)
	if err := store.CreateCapture(ctx, c, time.Hour); err == nil {
		t.Fatal("duplicate pod accepted")
	}
	if _, err := store.Capture(ctx, c.ID); err != ErrNotFound {
		t.Fatalf("after the rejected task: got %v, want no capture", err)
	}
	c.Tasks = c.Tasks[:1]
	if err := store.CreateCapture(ctx, c, time.Hour); err != nil {
		t.Fatalf("retry with one task: %v", err)
	}
	got, err := store.Capture(ctx, c.ID)
	if err != nil || len(got.Tasks) != 1 || got.Tasks[0].Pod != task.Pod || got.Tasks[0].Node != task.Node || got.Tasks[0].State != task.State {
		t.Fatalf("tasks after retry: %+v, error %v", got.Tasks, err)
	}
}

// disconnectingBlobs models a remote store that honors the caller's context.
type disconnectingBlobs struct {
	Blobs
	disconnect context.CancelFunc
	deleted    []string
}

func (b *disconnectingBlobs) Delete(ctx context.Context, key string) error {
	b.disconnect()
	if err := ctx.Err(); err != nil {
		return err
	}
	b.deleted = append(b.deleted, key)
	return nil
}

func TestCaptureDeletionFinishesWhenTheRequesterDisconnects(t *testing.T) {
	store := OpenTestStore(t)
	request, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	c := api.Capture{ID: uuid.NewString(), Requester: "alice", State: api.StateRunning,
		CaptureRequest: api.CaptureRequest{Cluster: uuid.NewString()}, Tasks: []api.Task{{Pod: "pod", Node: "node", State: api.StateRunning}}}
	agents := newAgents()
	node := agents.connect(c.Cluster, "node", "")
	blobs := &disconnectingBlobs{disconnect: func() {
		if len(node) != 1 {
			t.Errorf("sent %d control commands before blob cleanup, want one", len(node))
		}
		disconnect()
	}}
	h := Hub{Config: Config{Store: store, Blobs: blobs}, agents: agents}
	if err := store.CreateCapture(t.Context(), c, time.Hour); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(t.Context(), c.ID)
	for _, name := range []string{"pod/first.log", "pod/second.log"} {
		a := storedArtifact{Artifact: api.Artifact{Name: name}, Blob: uuid.NewString(), Key: []byte("fixture")}
		if added, err := store.AddArtifact(t.Context(), c.ID, a); !added || err != nil {
			t.Fatalf("add %s: %v", name, err)
		}
	}
	req := httptest.NewRequestWithContext(request, "DELETE", "/api/captures/"+c.ID, nil)
	req.SetPathValue("id", c.ID)
	if err := h.deleteCapture(httptest.NewRecorder(), req, User{Name: c.Requester}); err != nil {
		t.Errorf("delete capture: %v", err)
	}
	if len(blobs.deleted) != 2 {
		t.Errorf("deleted %d of 2 blobs", len(blobs.deleted))
	}
	entries, err := store.AuditLog(t.Context(), nil, 0, 10, c.ID, c.Requester)
	if err != nil || len(entries) != 1 || entries[0].Action != "capture.delete" {
		t.Fatalf("deletion audit: %+v, %v", entries, err)
	}
}

func TestFailedCaptureDeletionKeepsRecordedEvidence(t *testing.T) {
	for _, action := range []string{"capture.delete", expireAction} {
		t.Run(action, func(t *testing.T) {
			ctx := t.Context()
			store := storeAcceptingOnlyAudit(t, "capture.request")
			blobs := DirBlobs(t.TempDir())
			h := Hub{Config: Config{Store: store, Blobs: blobs, MasterKey: make([]byte, 32)}, agents: newAgents()}
			c := api.Capture{ID: uuid.NewString(), Requester: uuid.NewString(), State: api.StateRunning,
				CaptureRequest: api.CaptureRequest{Cluster: uuid.NewString()}, Tasks: []api.Task{{Pod: "pod", Node: "node", State: api.StateRunning}}}
			if err := store.CreateCapture(ctx, c, -time.Hour); err != nil {
				t.Fatal(err)
			}
			defer store.DeleteCapture(ctx, c.ID)
			node := h.agents.connect(c.Cluster, "node", "")
			const content = "synthetic recording"
			a, err := h.keep(ctx, "pod/fixture.log", strings.NewReader(content))
			if err != nil {
				t.Fatal(err)
			}
			if added, err := store.AddArtifact(ctx, c.ID, a); !added || err != nil {
				t.Fatalf("add evidence: %v, %v", added, err)
			}
			actor := c.Requester
			if action == expireAction {
				actor = "retention"
			}
			remove := func() error {
				if action == expireAction {
					return h.remove(ctx, c.ID, actor, action)
				}
				req := httptest.NewRequestWithContext(ctx, "DELETE", "/api/captures/"+c.ID, nil)
				req.SetPathValue("id", c.ID)
				return h.deleteCapture(httptest.NewRecorder(), req, User{Name: c.Requester})
			}
			if err := remove(); err == nil {
				t.Fatal("expected a deletion audit error")
			}
			got, file, err := h.visibleArtifact(ctx, User{Name: c.Requester}, c.ID, a.Name)
			if err != nil || got.State != api.StateRunning || len(node) != 0 {
				t.Errorf("after failed deletion: state=%q, agent commands=%d, error=%v", got.State, len(node), err)
			}
			var data strings.Builder
			if err == nil {
				if err := h.plain(ctx, file, &data); err != nil || data.String() != content {
					t.Errorf("read evidence after failed deletion: %q, %v", data.String(), err)
				}
			}
			if err := blobs.Head(ctx, a.Blob); err != nil {
				t.Errorf("encrypted evidence after failed deletion: %v", err)
			}
			if action == expireAction {
				due, _, err := store.Expired(ctx)
				if err != nil || !slices.Contains(due, c.ID) {
					t.Fatalf("expiry retry candidate missing: %v, %v", due, err)
				}
			}
			if _, err := store.db.Exec(ctx, "DROP TABLE pg_temp.audit"); err != nil {
				t.Fatal(err)
			}
			if err := remove(); err != nil {
				t.Fatal("retry:", err)
			}
			if _, err := store.Capture(ctx, c.ID); !errors.Is(err, ErrNotFound) {
				t.Errorf("capture after retry: %v", err)
			}
			if err := blobs.Head(ctx, a.Blob); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("encrypted evidence after retry: %v", err)
			}
			if len(node) != 1 {
				t.Errorf("agent commands: %d", len(node))
			} else if cmd := <-node; cmd.Type != "cancel" || cmd.ID != c.ID {
				t.Errorf("agent command: %+v", cmd)
			}
			entries, err := store.AuditLog(ctx, nil, 0, 10, c.ID, actor)
			if err != nil || len(entries) != 1 || entries[0].Action != action {
				t.Errorf("deletion audit: %+v, %v", entries, err)
			}
		})
	}
}

func TestAbortedDeletionLeavesAgentRecording(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	c := api.Capture{ID: uuid.NewString(), Requester: "fixture", State: api.StateRunning, CaptureRequest: api.CaptureRequest{Cluster: uuid.NewString()}, Tasks: []api.Task{{Pod: "pod", Node: "node", State: api.StateRunning}}}
	if err := store.CreateCapture(ctx, c, time.Hour); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(ctx, c.ID)
	request, disconnect := context.WithCancel(ctx)
	defer disconnect()
	config := store.db.Config()
	config.ConnConfig.Tracer = afterTestQuery(func(result pgx.TraceQueryEndData) {
		// The ownership lookup succeeds, then the requester disconnects before deletion.
		if result.CommandTag.Select() {
			disconnect()
		}
	})
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	h := Hub{Config: Config{Store: &Store{db: pool}}, agents: newAgents()}
	node := h.agents.connect(c.Cluster, "node", "")
	r := httptest.NewRequestWithContext(request, "DELETE", "/api/captures/"+c.ID, nil)
	r.SetPathValue("id", c.ID)
	if err := h.deleteCapture(httptest.NewRecorder(), r, User{Name: c.Requester}); !errors.Is(err, context.Canceled) {
		t.Fatalf("delete: %v", err)
	}
	if got, err := store.Capture(ctx, c.ID); err != nil || got.State != api.StateRunning {
		t.Fatalf("remaining capture state %s, error %v", got.State, err)
	}
	if len(node) != 0 {
		t.Fatalf("sent %q to the node although deletion failed", (<-node).Type)
	}
}

func TestRetentionPreservesCaptureKeptAfterExpiryScan(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	h := Hub{Config: Config{Store: store}}
	c := api.Capture{ID: uuid.NewString(), Requester: "fixture", State: api.StateCompleted}
	if err := store.CreateCapture(ctx, c, -time.Hour); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(ctx, c.ID)
	c, err := store.Capture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	due, _, err := store.Expired(ctx)
	if err != nil || !slices.Contains(due, c.ID) {
		t.Fatalf("expiry scan missed the capture: %v", err)
	}
	if _, err := store.SetHold(ctx, c.ID, time.Hour, "admin", "investigating"); err != nil {
		t.Fatal(err)
	}
	if err := h.remove(ctx, c.ID, "retention", expireAction); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Capture(ctx, c.ID); err != nil || got.KeptBy != "admin" {
		t.Errorf("capture after retention processed the stale candidate: kept by %q, error %v", got.KeptBy, err)
	}
	entries, err := store.AuditLog(ctx, nil, 0, 10, c.ID, "retention")
	if err != nil || len(entries) != 0 {
		t.Fatalf("expiry audit for a kept capture: %+v, %v", entries, err)
	}
	if expires, err := store.SetHold(ctx, c.ID, 0, "admin", ""); err != nil || !expires.Equal(c.ExpiresAt) {
		t.Fatalf("restored expiry: %v, %v", expires, err)
	}
	for range 2 {
		if err := h.remove(ctx, c.ID, "retention", expireAction); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Capture(ctx, c.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("released capture after expiry: %v", err)
	}
	entries, err = store.AuditLog(ctx, nil, 0, 10, c.ID, "retention")
	if err != nil || len(entries) != 1 || entries[0].Action != expireAction {
		t.Errorf("expiry audit after release: %+v, %v", entries, err)
	}
}

func TestShorteningAHoldReschedulesRetention(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	h := Hub{Config: Config{Store: store, MaxKeep: 90 * 24 * time.Hour}, changed: make(chan struct{}, 1)}
	c := api.Capture{ID: uuid.NewString(), Requester: "fixture", State: api.StateCompleted}
	if err := store.CreateCapture(ctx, c, time.Hour); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(ctx, c.ID)
	original, err := store.SetHold(ctx, c.ID, 60*24*time.Hour, "admin", "investigating")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequestWithContext(ctx, "POST", "/", strings.NewReader(`{"days":1,"reason":"finishing tomorrow"}`))
	req.SetPathValue("id", c.ID)
	if err := h.keepCapture(httptest.NewRecorder(), req, User{Name: "admin", Admin: true}); err != nil {
		t.Fatal(err)
	}
	got, err := store.Capture(ctx, c.ID)
	if err != nil || !got.ExpiresAt.Before(original) {
		t.Fatalf("shortened hold: %v, %v", got.ExpiresAt, err)
	}
	select {
	case <-h.changed:
	default:
		t.Fatal("retention is still waiting for the old deadline")
	}
}

func TestReleaseReturnsRestoredExpiryAfterRetentionDeletesCapture(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	c := api.Capture{ID: uuid.NewString(), Requester: "fixture", State: api.StateCompleted}
	if err := store.CreateCapture(ctx, c, -time.Hour); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(ctx, c.ID)
	stored, err := store.Capture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	expired := stored.ExpiresAt
	if _, err := store.SetHold(ctx, c.ID, 24*time.Hour, "admin", "investigating"); err != nil {
		t.Fatal(err)
	}
	h := Hub{Config: Config{Store: store}}
	// The restored deadline is already due. Retention wins before the handler replies.
	store.audited = func() {
		store.audited = nil
		if err := h.remove(ctx, c.ID, "retention", expireAction); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequestWithContext(ctx, "POST", "/", strings.NewReader(`{"days":0}`))
	req.SetPathValue("id", c.ID)
	res := httptest.NewRecorder()
	if err := h.keepCapture(res, req, User{Name: "admin", Admin: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Capture(ctx, c.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("capture after retention: %v", err)
	}
	var got api.Capture
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != c.ID || got.KeptBy != "" || got.KeptReason != "" || !got.ExpiresAt.Equal(expired) {
		t.Fatalf("released capture has expiry %s, held by %q for %q; want %s and no hold", got.ExpiresAt, got.KeptBy, got.KeptReason, expired)
	}
}

func TestCommittedCaptureChangesAuditedAfterDisconnect(t *testing.T) {
	store := OpenTestStore(t)
	for _, change := range []struct{ action, endpoint, body, state, commit string }{
		{"stop", "stop", "", api.StateRunning, "UPDATE"},
		{"cancel", "cancel", "", api.StateRunning, "COMMIT"},
		{"share", "share", `{"shared":true}`, api.StateCompleted, "UPDATE"},
		{"unshare", "share", `{"shared":false}`, api.StateCompleted, "UPDATE"},
		{"keep", "keep", `{"days":1,"reason":"fixture"}`, api.StateCompleted, "UPDATE"},
		{"release", "keep", `{"days":0}`, api.StateCompleted, "UPDATE"},
	} {
		t.Run(change.action, func(t *testing.T) {
			ctx := t.Context()
			user := StaticUser{Name: "alice", Token: "synthetic-token", Groups: []string{"admins"}}
			c := api.Capture{ID: uuid.NewString(), Requester: user.Name, State: change.state}
			if err := store.CreateCapture(ctx, c, time.Hour); err != nil {
				t.Fatal(err)
			}
			defer store.DeleteCapture(ctx, c.ID)
			if change.action == "unshare" {
				if err := store.Share(ctx, c.ID, true, "fixture"); err != nil {
					t.Fatal(err)
				}
			}
			if change.action == "release" {
				if _, err := store.SetHold(ctx, c.ID, 48*time.Hour, "holder", "fixture"); err != nil {
					t.Fatal(err)
				}
			}
			request, disconnect := context.WithCancel(ctx)
			defer disconnect()
			config := store.db.Config()
			config.ConnConfig.Tracer = afterTestQuery(func(result pgx.TraceQueryEndData) {
				if strings.HasPrefix(result.CommandTag.String(), change.commit) {
					disconnect()
				}
			})
			pool, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			h := Hub{Config: Config{Store: &Store{db: pool}, Users: []StaticUser{user}, AdminGroups: user.Groups, MaxKeep: 48 * time.Hour}, agents: newAgents()}
			req := httptest.NewRequestWithContext(request, "POST", "/api/captures/"+c.ID+"/"+change.endpoint, strings.NewReader(change.body))
			req.Header.Set("Authorization", "Bearer "+user.Token)
			h.Handler().ServeHTTP(httptest.NewRecorder(), req)
			if request.Err() == nil {
				t.Fatal("fixture did not disconnect after commit")
			}
			entries, err := store.AuditLog(ctx, nil, 0, 10, c.ID, user.Name)
			if err != nil || len(entries) != 1 || entries[0].Action != "capture."+change.action {
				t.Fatalf("committed %s audit: %+v, %v", change.action, entries, err)
			}
		})
	}
}

func TestRetentionCancelsRecordingOnItsNodes(t *testing.T) {
	store := OpenTestStore(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	h := Hub{Config: Config{Store: store}, agents: newAgents(), changed: make(chan struct{}, 1)}
	cluster := uuid.NewString()
	recording := h.agents.connect(cluster, "recording", "")
	queued := h.agents.connect(cluster, "queued", "")
	finished := h.agents.connect(cluster, "finished", "")
	other := h.agents.connect(uuid.NewString(), "recording", "")
	c := api.Capture{ID: uuid.NewString(), Requester: "fixture", State: api.StateRunning,
		CaptureRequest: api.CaptureRequest{Cluster: cluster}, Tasks: []api.Task{
			{Pod: "a", Node: "recording", State: api.StateRunning},
			{Pod: "b", Node: "recording", State: api.StateQueued},
			{Pod: "d", Node: "queued", State: api.StateQueued},
			{Pod: "c", Node: "finished", State: api.StateCompleted},
		}}
	if err := store.CreateCapture(ctx, c, -time.Second); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(t.Context(), c.ID)
	stopped := make(chan struct{})
	go func() { defer close(stopped); h.RunRetention(ctx) }()
	defer func() { cancel(); <-stopped }()
	for _, stream := range []chan api.Command{recording, queued} {
		select {
		case cmd := <-stream:
			if cmd.Type != "cancel" || cmd.ID != c.ID {
				t.Fatalf("active node got %+v", cmd)
			}
		case <-ctx.Done():
			t.Fatal("active node did not receive cancellation on expiry")
		}
	}
	if _, err := store.Capture(ctx, c.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired capture lookup: %v", err)
	}
	if len(recording) != 0 || len(queued) != 0 || len(finished) != 0 || len(other) != 0 {
		t.Fatal("cancellation was duplicated or reached an unrelated node")
	}
}

func TestHoldGetsFullRequestedDuration(t *testing.T) {
	store := OpenTestStore(t)
	h := Hub{Config: Config{Store: store, MaxKeep: 24 * time.Hour}}
	c := api.Capture{ID: uuid.NewString(), State: api.StateCompleted}
	if err := store.CreateCapture(t.Context(), c, time.Hour); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(t.Context(), c.ID)
	var before time.Time
	if err := store.db.QueryRow(t.Context(), "SELECT now()").Scan(&before); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(before.Add(-2 * time.Minute)))
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/", strings.NewReader(`{"days":1,"reason":"investigation"}`))
		req.SetPathValue("id", c.ID)
		res := httptest.NewRecorder()
		if err := h.keepCapture(res, req, User{Name: "admin", Admin: true}); err != nil {
			t.Fatal(err)
		}
		var reply api.Capture
		if err := json.Unmarshal(res.Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		var deadline, after time.Time
		if err := store.db.QueryRow(t.Context(), "SELECT expires_at, now() FROM captures WHERE id=$1", c.ID).Scan(&deadline, &after); err != nil {
			t.Fatal(err)
		}
		if deadline.Before(before.Add(24*time.Hour)) || deadline.After(after.Add(24*time.Hour)) || !reply.ExpiresAt.Equal(deadline) {
			t.Fatalf("one-day hold starting between %s and %s persisted %s and returned %s", before, after, deadline, reply.ExpiresAt)
		}
	})
}

func TestFailedHoldAuditPreservesPriorDeadline(t *testing.T) {
	for _, change := range []struct{ action, body string }{
		{"capture.keep", `{"days":1,"reason":"finishing tomorrow"}`},
		{"capture.release", `{"days":0}`},
	} {
		t.Run(change.action, func(t *testing.T) {
			ctx := t.Context()
			store := OpenTestStore(t)
			c := api.Capture{ID: uuid.NewString(), Requester: "fixture", State: api.StateCompleted}
			if err := store.CreateCapture(ctx, c, -time.Hour); err != nil {
				t.Fatal(err)
			}
			defer store.DeleteCapture(ctx, c.ID)
			deadline, err := store.SetHold(ctx, c.ID, 72*time.Hour, "holder", "investigating")
			if err != nil {
				t.Fatal(err)
			}
			h := Hub{Config: Config{Store: storeAcceptingOnlyAudit(t, "capture.request"), MaxKeep: 90 * 24 * time.Hour}}
			submit := func() error {
				req := httptest.NewRequestWithContext(ctx, "POST", "/", strings.NewReader(change.body))
				req.SetPathValue("id", c.ID)
				return h.keepCapture(httptest.NewRecorder(), req, User{Name: "admin", Admin: true})
			}
			if err := submit(); err == nil {
				t.Fatal("expected an audit error")
			}
			h.Store = store
			// A restored deadline would already be due. Run the real expiry check.
			if err := h.remove(ctx, c.ID, "retention", expireAction); err != nil {
				t.Fatal(err)
			}
			got, err := store.Capture(ctx, c.ID)
			if err != nil || got.KeptBy != "holder" || got.KeptReason != "investigating" || !got.ExpiresAt.Equal(deadline) {
				t.Errorf("after failed audit: held by %q for %q until %s, expected %s: %v", got.KeptBy, got.KeptReason, got.ExpiresAt, deadline, err)
			}
			if err := submit(); err != nil {
				t.Fatal("retry:", err)
			}
			entries, err := store.AuditLog(ctx, nil, 0, 10, c.ID, "admin")
			if err != nil || len(entries) != 1 || entries[0].Action != change.action {
				t.Fatalf("audit after retry: %v, %v", entries, err)
			}
		})
	}
}

func TestCancellationCanRetryAfterAuditFailure(t *testing.T) {
	ctx := t.Context()
	store := storeAcceptingOnlyAudit(t, "capture.request")
	user := StaticUser{Name: uuid.NewString(), Token: "synthetic-token"}
	h := Hub{Config: Config{Store: store, Users: []StaticUser{user}}, agents: newAgents()}
	handler := h.Handler()
	c := api.Capture{ID: uuid.NewString(), Requester: user.Name, State: api.StateRunning, CaptureRequest: api.CaptureRequest{Cluster: uuid.NewString()}, Tasks: []api.Task{{Pod: "pod", Node: "node", State: api.StateRunning}}}
	if err := store.CreateCapture(ctx, c, time.Hour); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(ctx, c.ID)
	node := h.agents.connect(c.Cluster, "node", "")
	cancel := func() int {
		req := httptest.NewRequestWithContext(ctx, "POST", "/api/captures/"+c.ID+"/cancel", nil)
		req.Header.Set("Authorization", "Bearer "+user.Token)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		return res.Code
	}
	if code := cancel(); code != 500 {
		t.Fatalf("failed audit returned HTTP %d", code)
	}
	before, err := store.Capture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if before.State != api.StateRunning || before.FinishedAt != nil || before.Tasks[0].State != api.StateRunning || len(node) != 0 {
		t.Errorf("failed cancellation left capture %s, task %s and %d agent commands", before.State, before.Tasks[0].State, len(node))
	}
	if _, err := store.db.Exec(ctx, "DROP TABLE pg_temp.audit"); err != nil {
		t.Fatal(err)
	}
	if code := cancel(); code != 200 {
		t.Fatalf("retry returned HTTP %d", code)
	}
	after, err := store.Capture(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.State != api.StateCancelled || after.FinishedAt == nil || after.Tasks[0].State != api.StateCancelled {
		t.Fatalf("after retry: %+v", after)
	}
	if len(node) != 1 {
		t.Fatalf("retry sent %d commands", len(node))
	}
	if command := <-node; command.ID != c.ID || command.Type != "cancel" {
		t.Fatalf("retry command: %+v", command)
	}
	entries, err := store.AuditLog(ctx, nil, 0, 10, c.ID, user.Name)
	if err != nil || len(entries) != 1 || entries[0].Action != "capture.cancel" {
		t.Fatalf("retry audit: %v, %v", entries, err)
	}
}
