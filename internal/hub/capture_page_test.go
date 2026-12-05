package hub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"

	"asservat.local/asservat/internal/api"
)

func TestCapturePageContinuesWithinTimestamp(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	who := "page-" + uuid.NewString()
	defer store.db.Exec(ctx, "DELETE FROM captures WHERE requester = $1", who)
	var numbers []int64
	at := time.Now().UTC().Truncate(time.Microsecond)
	for range 3 {
		var n int64
		err := store.db.QueryRow(ctx, `INSERT INTO captures (id, requester, cluster, request, sensitive, state, created_at, expires_at)
 VALUES ($1, $2, 'test', '{"kind":"logs"}', false, 'Completed', $3, $4) RETURNING number`,
			uuid.NewString(), who, at, at.Add(time.Hour)).Scan(&n)
		if err != nil {
			t.Fatal(err)
		}
		numbers = append(numbers, n)
	}
	h := Hub{Config: Config{Store: store}}
	query := url.Values{"limit": {"1"}, "q": {who}}
	list := func() []api.Capture {
		t.Helper()
		res := httptest.NewRecorder()
		if err := h.listCaptures(res, httptest.NewRequest("GET", "/api/captures?"+query.Encode(), nil), User{Admin: true}); err != nil {
			t.Fatal(err)
		}
		var captures []api.Capture
		if err := json.Unmarshal(res.Body.Bytes(), &captures); err != nil {
			t.Fatal(err)
		}
		return captures
	}
	for i := len(numbers) - 1; i >= 0; i-- {
		captures := list()
		if len(captures) != 1 {
			t.Fatalf("page %d contained %d captures, want one", len(numbers)-i, len(captures))
		}
		if captures[0].Number != numbers[i] {
			t.Errorf("page %d returned capture %d, want %d", len(numbers)-i, captures[0].Number, numbers[i])
		}
		query.Set("before", captures[0].CreatedAt.Format(time.RFC3339Nano))
		query.Set("beforeNumber", strconv.FormatInt(captures[0].Number, 10))
	}
	if captures := list(); len(captures) != 0 {
		t.Fatalf("extra page: %+v", captures)
	}
	query.Del("beforeNumber")
	if captures := list(); len(captures) != 0 {
		t.Fatalf("timestamp-only cursor included its boundary: %+v", captures)
	}
}

func TestActiveCaptureListAndCountUsePairedSharedPlaces(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	owner, reader := uuid.NewString(), uuid.NewString()
	defer store.db.Exec(ctx, "DELETE FROM captures WHERE requester = $1", owner)
	east, west := uuid.NewString(), uuid.NewString()
	for _, place := range []Place{{Cluster: east, Namespace: "one"}, {Cluster: west, Namespace: "two"}, {Cluster: east, Namespace: "two"}} {
		_, err := store.db.Exec(ctx, `INSERT INTO captures (id, requester, cluster, request, sensitive, shared, state, expires_at)
 VALUES ($1, $2, $3, jsonb_build_object('kind', 'logs', 'namespace', $4::text), false, true, 'Running', now() + interval '1 hour')`,
			uuid.NewString(), owner, place.Cluster, place.Namespace)
		if err != nil {
			t.Fatal(err)
		}
	}
	shared := []Place{{Cluster: east, Namespace: "one"}, {Cluster: west, Namespace: "two"}}
	active := true
	captures, err := store.Captures(ctx, reader, shared, nil, 0, 10, nil, &active)
	if err != nil {
		t.Fatal(err)
	}
	count, err := store.InProgress(ctx, reader, shared)
	if err != nil || count != 2 || len(captures) != count {
		t.Fatalf("shared active captures: list %d, count %d, error %v", len(captures), count, err)
	}
	for _, c := range captures {
		if c.Cluster == east && c.Namespace == "two" {
			t.Fatal("listed a cluster and namespace from different grants")
		}
	}
}

// A capture from before a request could hold several recordings names its
// kind at the top of the request: a search finds it by that kind and by
// the kind's name, as it finds the others.
func TestASearchFindsACaptureInTheShortForm(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	id, who := uuid.NewString(), "finder-"+uuid.NewString()[:8]
	if _, err := store.db.Exec(ctx, `INSERT INTO captures(id, requester, cluster, request, sensitive, state, expires_at) VALUES ($1, $2, 'c', $3, false, 'Completed', now() + interval '1 hour')`,
		id, who, `{"cluster":"c","namespace":"payments","workload":"Deployment/api","kind":"pcap","reason":"50% api_worker C:\\temp"}`); err != nil {
		t.Fatal(err)
	}
	defer store.db.Exec(ctx, `DELETE FROM captures WHERE id = $1`, id)
	for _, words := range [][]string{{"pcap"}, {"network", "traffic", "payments"}, {"50%", "api_worker", `C:\temp`}} {
		found, err := store.Captures(ctx, who, nil, nil, 0, 10, words, nil)
		if err != nil || len(found) != 1 || found[0].ID != id {
			t.Errorf("looking for %v: %v, %d captures", words, err, len(found))
		}
	}
	for _, word := range []string{"strace", "pay%ts", "pa_ments", `net\work`} {
		found, err := store.Captures(ctx, who, nil, nil, 0, 10, []string{word}, nil)
		if err != nil || len(found) != 0 {
			t.Errorf("looking for absent literal %q: %v, %d captures", word, err, len(found))
		}
	}
}

func TestCaptureListSurvivesUnresponsiveSharedCluster(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	reader, owner := uuid.NewString(), uuid.NewString()
	defer store.db.Exec(ctx, "DELETE FROM captures WHERE requester IN ($1,$2)", reader, owner)
	h := Hub{Config: Config{Store: store}, agents: newAgents()}
	silent, healthy := uuid.NewString(), uuid.NewString()
	h.agents.connect(silent, "node", "test")
	commands := h.agents.connect(healthy, "node", "test")
	go func() {
		select {
		case cmd := <-commands:
			h.agents.answer(healthy, cmd.ID, api.Reply{Allowed: true})
		case <-ctx.Done():
		}
	}()
	for _, row := range []struct {
		cluster, requester string
		shared             bool
	}{
		{silent, reader, false}, {silent, owner, true}, {healthy, owner, true},
	} {
		_, err := store.db.Exec(ctx, `INSERT INTO captures (id, requester, cluster, request, sensitive, shared, state, expires_at)
VALUES ($1, $2, $3, jsonb_build_object('kind','logs','namespace','payments','cluster',$3::text), false, $4, 'Running', now()+interval '1 hour')`,
			uuid.NewString(), row.requester, row.cluster, row.shared)
		if err != nil {
			t.Fatal(err)
		}
	}
	// A browser can leave the connection open. Bound the test itself so it
	// fails if a permission query consumes the entire request lifetime.
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	r := httptest.NewRequestWithContext(reqCtx, "GET", "/api/captures", nil)
	res := httptest.NewRecorder()
	if err := h.listCaptures(res, r, User{Name: reader}); err != nil {
		t.Fatal(err)
	}
	var captures []api.Capture
	if err := json.Unmarshal(res.Body.Bytes(), &captures); err != nil {
		t.Fatal(err)
	}
	if len(captures) != 2 {
		t.Fatalf("got %d captures, want own and authorized shared capture", len(captures))
	}
	for _, c := range captures {
		if c.Requester != reader && c.Cluster != healthy {
			t.Fatal("included shared capture without permission")
		}
	}
}

func TestCaptureSearchFindsDisplayedApprovalState(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	requester := uuid.NewString()
	defer store.db.Exec(ctx, "DELETE FROM captures WHERE requester = $1", requester)
	pending := api.Capture{ID: uuid.NewString(), Requester: requester, State: api.StatePendingApproval}
	completed := api.Capture{ID: uuid.NewString(), Requester: requester, State: api.StateCompleted}
	for _, c := range []api.Capture{pending, completed} {
		if err := store.CreateCapture(ctx, c, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	for _, words := range [][]string{{"Awaiting", "approval"}, {"PendingApproval"}} {
		found, err := store.Captures(ctx, requester, nil, nil, 0, 10, words, nil)
		if err != nil || len(found) != 1 || found[0].ID != pending.ID {
			t.Errorf("search %v returned %d captures, want just the one awaiting approval: %v", words, len(found), err)
		}
	}
}

func TestFirstPageIncludesRecordsAheadOfTheHubClock(t *testing.T) {
	store := OpenTestStore(t)
	ctx := t.Context()
	id := uuid.NewString()
	c := api.Capture{ID: id, Requester: id, State: api.StateCompleted}
	if err := store.CreateCapture(ctx, c, time.Hour); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(ctx, id)
	if err := store.Audit(ctx, id, "capture.create", id, nil); err != nil {
		t.Fatal(err)
	}
	c, err := store.Capture(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	h := Hub{Config: Config{Store: store}}
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(c.CreatedAt.Add(-2 * time.Hour)))
		for _, page := range []struct {
			path string
			list func(http.ResponseWriter, *http.Request, User) error
		}{{"/api/captures?q=" + id, h.listCaptures}, {"/api/audit?actor=" + id, h.auditLog}} {
			res := httptest.NewRecorder()
			if err := page.list(res, httptest.NewRequestWithContext(t.Context(), "GET", page.path, nil), User{Admin: true}); err != nil {
				t.Fatal(err)
			}
			var rows []json.RawMessage
			if err := json.Unmarshal(res.Body.Bytes(), &rows); err != nil || len(rows) != 1 {
				t.Errorf("%s returned %d rows, want the newly stored record: %v", page.path, len(rows), err)
			}
		}
	})
}

func TestCaptureStateFiltersLimitPermissionReviews(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	reader := StaticUser{Name: uuid.NewString(), Token: "synthetic-reader-token"}
	cluster, owner := uuid.NewString(), uuid.NewString()
	defer store.db.Exec(ctx, "DELETE FROM captures WHERE requester = $1", owner)
	for _, state := range []string{api.StateCompleted, api.StateRunning} {
		c := api.Capture{ID: uuid.NewString(), Requester: owner, State: state, CaptureRequest: api.CaptureRequest{Cluster: cluster, Namespace: strings.ToLower(state), Kind: api.KindLogs}}
		if err := store.CreateCapture(ctx, c, time.Hour); err != nil {
			t.Fatal(err)
		}
		if err := store.Share(ctx, c.ID, true, owner); err != nil {
			t.Fatal(err)
		}
	}
	h := Hub{Config: Config{Store: store, Users: []StaticUser{reader}}, agents: newAgents()}
	commands := h.agents.connect(cluster, "node", "test")
	var reviews atomic.Int32
	go func() {
		for {
			select {
			case cmd := <-commands:
				reviews.Add(1)
				h.agents.answer(cluster, cmd.ID, api.Reply{Allowed: true})
			case <-ctx.Done():
				return
			}
		}
	}()
	handler := h.Handler()
	for _, tc := range []struct {
		path string
		want int32
	}{{"/api/captures/progress", 1}, {"/api/captures?state=active", 1}, {"/api/captures?state=done", 1}, {"/api/captures", 2}} {
		req := httptest.NewRequestWithContext(ctx, "GET", tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+reader.Token)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != 200 {
			t.Fatalf("%s: HTTP %d: %s", tc.path, res.Code, res.Body)
		}
		if got := reviews.Swap(0); got != tc.want {
			t.Errorf("%s issued %d permission reviews, want %d", tc.path, got, tc.want)
		}
		if tc.path == "/api/captures/progress" {
			var progress struct{ Active int }
			if err := json.Unmarshal(res.Body.Bytes(), &progress); err != nil || progress.Active != 1 {
				t.Errorf("progress: %s", res.Body)
			}
		} else {
			var captures []api.Capture
			if err := json.Unmarshal(res.Body.Bytes(), &captures); err != nil || len(captures) != int(tc.want) {
				t.Errorf("%s: %s", tc.path, res.Body)
			}
		}
	}
}
