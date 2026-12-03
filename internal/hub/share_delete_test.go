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
			c := api.Capture{ID: uuid.NewString(), Requester: user.Name, State: api.StateCompleted, ExpiresAt: time.Now().Add(time.Hour)}
			if err := store.CreateCapture(ctx, c); err != nil {
				t.Fatal(err)
			}
			defer store.DeleteCapture(ctx, c.ID)
			if err := store.Share(ctx, c.ID, !shared); err != nil {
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
			entries, err := store.AuditLog(ctx, time.Now().Add(time.Hour), 0, 10, c.ID, user.Name)
			if err != nil || len(entries) != 0 {
				t.Fatalf("audit after deletion: %+v, %v", entries, err)
			}
		})
	}
}
