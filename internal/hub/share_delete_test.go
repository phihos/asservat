package hub

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"asservat.local/asservat/internal/api"
)

func TestSharingDoesNotSucceedAfterDeletion(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprintf("shared=%t", shared), func(t *testing.T) {
			ctx := t.Context()
			store := OpenTestStore(t)
			user := StaticUser{Name: "owner", Token: "synthetic-owner-token"}
			c := api.Capture{ID: uuid.NewString(), Requester: user.Name, State: api.StateCompleted}
			if err := store.CreateCapture(ctx, c, time.Hour); err != nil {
				t.Fatal(err)
			}
			defer store.DeleteCapture(ctx, c.ID)
			if err := store.Share(ctx, c.ID, !shared, "fixture"); err != nil {
				t.Fatal(err)
			}
			config := store.db.Config()
			// Delete on a separate connection after the ownership check.
			config.ConnConfig.Tracer = afterTestQuery(func(result pgx.TraceQueryEndData) {
				if result.CommandTag.Select() {
					if _, err := store.DeleteCapture(ctx, c.ID); err != nil {
						t.Error(err)
					}
				}
			})
			pool, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			h := Hub{Config: Config{Store: &Store{db: pool}, Users: []StaticUser{user}}}
			req := httptest.NewRequest(http.MethodPost, "/api/captures/"+c.ID+"/share", strings.NewReader(fmt.Sprintf(`{"shared":%t}`, shared)))
			req.Header.Set("Authorization", "Bearer "+user.Token)
			res := httptest.NewRecorder()
			h.Handler().ServeHTTP(res, req)
			if res.Code != http.StatusNotFound {
				t.Errorf("status after deletion: got %d, want 404", res.Code)
			}
			entries, err := store.AuditLog(ctx, nil, 0, 10, c.ID, user.Name)
			if err != nil || len(entries) != 0 {
				t.Fatalf("audit after deletion: %+v, %v", entries, err)
			}
		})
	}
}

func TestSharingRetriesAfterAuditFailure(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprintf("shared=%t", shared), func(t *testing.T) {
			ctx := t.Context()
			store := storeAcceptingOnlyAudit(t, "capture.request")
			user := StaticUser{Name: uuid.NewString(), Token: "synthetic-owner-token"}
			c := api.Capture{ID: uuid.NewString(), Requester: user.Name, State: api.StateCompleted}
			if err := store.CreateCapture(ctx, c, time.Hour); err != nil {
				t.Fatal(err)
			}
			defer store.DeleteCapture(ctx, c.ID)
			h := Hub{Config: Config{Store: store, Users: []StaticUser{user}}}
			closed := false
			if !shared {
				if _, err := store.db.Exec(ctx, "UPDATE captures SET shared=true WHERE id=$1::uuid", c.ID); err != nil {
					t.Fatal(err)
				}
				h.views.open = map[string]*view{"colleague": {sources: []viewSource{{capture: c.ID, shared: true}}, end: func() { closed = true }}}
			}
			handler := h.Handler()
			change := func() int {
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/captures/"+c.ID+"/share", strings.NewReader(fmt.Sprintf(`{"shared":%t}`, shared)))
				req.Header.Set("Authorization", "Bearer "+user.Token)
				res := httptest.NewRecorder()
				handler.ServeHTTP(res, req)
				return res.Code
			}
			if status := change(); status != http.StatusInternalServerError {
				t.Fatalf("audit failure returned HTTP %d", status)
			}
			before, err := store.Capture(ctx, c.ID)
			if err != nil || before.Shared == shared || closed {
				t.Errorf("after failed audit: shared=%t, viewer closed=%t, error=%v", before.Shared, closed, err)
			}
			if _, err := store.db.Exec(ctx, "DROP TABLE pg_temp.audit"); err != nil {
				t.Fatal(err)
			}
			if status := change(); status != http.StatusOK {
				t.Fatalf("retry returned HTTP %d", status)
			}
			after, err := store.Capture(ctx, c.ID)
			wantViewerClosed := !shared
			if err != nil || after.Shared != shared || closed != wantViewerClosed {
				t.Errorf("after retry: shared=%t, viewer closed=%t, error=%v", after.Shared, closed, err)
			}
			action := "capture.unshare"
			if shared {
				action = "capture.share"
			}
			entries, err := store.AuditLog(ctx, nil, 0, 10, c.ID, user.Name)
			if err != nil || len(entries) != 1 || entries[0].Action != action {
				t.Fatalf("retry audit: %v, %v", entries, err)
			}
		})
	}
}
