package hub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"asservat.local/asservat/internal/api"
)

func TestWatchCreationReturnsTheInsertedWatchAfterItEnds(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	store := OpenTestStore(t)
	h := Hub{Config: Config{Store: store}, agents: newAgents()}
	stream := h.agents.connect("edge", "node", "")
	go func() {
		select {
		case cmd := <-stream:
			h.agents.answer("edge", cmd.ID, api.Reply{Selector: "app=example"})
		case <-ctx.Done():
		}
	}()
	user := User{Name: uuid.NewString(), Admin: true}
	var inserted api.Watch
	// Exhaust this one-shot watch after its creation is audited, before the
	// handler can read it back or send its response.
	store.audited = func() {
		rows, err := store.Watches(ctx, user.Name)
		if err != nil || len(rows) != 1 {
			t.Fatalf("inserted watch: %v, %v", rows, err)
		}
		inserted = rows[0]
		if remaining, err := store.FireWatchOnce(ctx, inserted.ID, "fixture"); remaining != 0 || err != nil {
			t.Fatalf("count: %d, %v", remaining, err)
		}
		if err := store.DeleteWatch(ctx, inserted.ID); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/watches", strings.NewReader(
		`{"cluster":"edge","namespace":"test","workload":"Deployment/example","kind":"pod-state","when":{"kind":"time","params":{"at":"2000-01-01T00:00:00Z"}}}`))
	res := httptest.NewRecorder()
	if err := h.createWatch(res, req, user); err != nil {
		t.Fatalf("create after last trigger: %v", err)
	}
	var got api.Watch
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if res.Code != http.StatusCreated || got.ID == "" || got.ID != inserted.ID || got.CreatedAt.IsZero() || !got.CreatedAt.Equal(inserted.CreatedAt) || got.Remaining != 1 {
		t.Fatalf("creation response: %d, %+v", res.Code, got)
	}
}
