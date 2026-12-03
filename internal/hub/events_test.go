package hub

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type firstFlush struct {
	*httptest.ResponseRecorder
	onFirst func()
}

func (w *firstFlush) Flush() {
	w.ResponseRecorder.Flush()
	if w.onFirst != nil {
		w.onFirst()
		w.onFirst = nil
	}
}

func TestConsoleReceivesEachKindOfChangeAfterBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, err := New(Config{MasterKey: make([]byte, 32), Retention: time.Hour, StreamBeat: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		// Hold the opening flush until a busy capture, an audit update and
		// an agent disconnect have all happened. No later event repairs a loss.
		w := &firstFlush{httptest.NewRecorder(), func() {
			for range 200 {
				h.notify("capture")
			}
			h.hint(auditHint)
			h.hint(agentHint)
		}}
		if err := h.events(w, httptest.NewRequestWithContext(ctx, "GET", "/api/events", nil), User{}); err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"changed", "audit", "agents"} {
			if n := strings.Count(w.Body.String(), "data: "+kind+"\n\n"); n != 1 {
				t.Errorf("received %d %q hints, want one", n, kind)
			}
		}
	})
}
