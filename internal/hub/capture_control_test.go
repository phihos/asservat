package hub

import (
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"asservat.local/asservat/internal/api"
)

func TestCaptureControlSendsOneCommandPerAffectedNode(t *testing.T) {
	dsn := os.Getenv("ASSERVAT_TEST_DSN")
	if dsn == "" {
		t.Skip("ASSERVAT_TEST_DSN is not set")
	}
	ctx := t.Context()
	store, err := OpenStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	user := StaticUser{Name: "alice", Token: "synthetic-token"}
	h := Hub{Config: Config{Store: store, Users: []StaticUser{user}}, agents: newAgents()}
	handler := h.Handler()
	a := h.agents.connect("edge", "a", "")
	b := h.agents.connect("edge", "b", "")
	idle := h.agents.connect("edge", "idle", "")
	c := api.Capture{ID: uuid.NewString(), Requester: user.Name, CaptureRequest: api.CaptureRequest{Cluster: "edge"},
		State: api.StateRunning, ExpiresAt: time.Now().Add(time.Hour)}
	for _, task := range []api.Task{{Pod: "one", Node: "a"}, {Pod: "two", Node: "a"}, {Pod: "three", Node: "b"}} {
		task.State = api.StateRunning
		c.Tasks = append(c.Tasks, task)
	}
	if err := store.CreateCapture(ctx, c); err != nil {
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
