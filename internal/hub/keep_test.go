package hub_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"asservat.local/asservat/internal/api"
	"asservat.local/asservat/internal/hub"
)

// An investigation can outlast the retention: an administrator keeps one
// capture longer, for a reason and up to what the installation allows, and
// the audit log says who, until when and why. Released, it is the
// retention's again. Nobody else keeps or releases anything.
func TestAnAdministratorKeepsACaptureBeyondTheRetention(t *testing.T) {
	f, capture, _ := viewed(t, map[string][]byte{"api-1/pod.json": []byte(`{}`)}, func(c *hub.Config) { c.MaxKeep = 30 * 24 * time.Hour })
	keep := func(token string, in map[string]any) (int, string) {
		code, b := f.call(token, "POST", "/api/captures/"+capture+"/keep", in)
		return code, string(b)
	}
	// The capture has ended: its agent says so.
	done, _ := json.Marshal(api.TaskStatus{Pod: "api-1", State: api.StateCompleted})
	req, _ := http.NewRequest("POST", f.url+"/agent/captures/"+capture+"/status", bytes.NewReader(done))
	req.Header.Set("Authorization", "Bearer join-token-of-the-cluster-with-viewed-files-0123456789")
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != 200 {
		t.Fatal("the agent's report that the capture is complete:", err, res)
	}
	before := f.capture("alice-token", capture).ExpiresAt
	// What is not kept is not released: its time is the retention's and stays as it is.
	if code, b := keep("root-token", map[string]any{"days": 0}); code != 409 {
		t.Fatal("released a capture that nobody keeps:", code, b)
	}
	if now := f.capture("alice-token", capture).ExpiresAt; !now.Equal(before) {
		t.Fatalf("its time moved from %s to %s", before, now)
	}
	// One that has not ended is neither kept nor released: releasing could have it deleted while it records.
	running := f.capture("alice-token", capture)
	code, b := f.call("alice-token", "POST", "/api/captures", map[string]any{"cluster": running.Cluster, "namespace": running.Namespace, "workload": running.Workload, "recordings": []map[string]string{{"kind": "pod-state"}}})
	var begun struct{ ID, State string }
	if json.Unmarshal(b, &begun) != nil || code != 201 {
		t.Fatal("a second capture:", code, string(b))
	}
	t.Cleanup(func() { f.call("root-token", "DELETE", "/api/captures/"+begun.ID, nil) })
	if code, b := f.call("root-token", "POST", "/api/captures/"+begun.ID+"/keep", map[string]any{"days": 5, "reason": "early"}); code != 409 {
		t.Fatalf("kept a capture that is %s: %d %s", begun.State, code, b)
	}
	if code, b := keep("alice-token", map[string]any{"days": 10, "reason": "mine"}); code != 403 {
		t.Fatal("its requester kept a capture:", code, b)
	}
	if code, b := keep("mallory-token", map[string]any{"days": 10, "reason": "x"}); code != 404 && code != 403 {
		t.Fatal("someone else kept a capture:", code, b)
	}
	if code, b := keep("root-token", map[string]any{"days": 10}); code != 400 || !strings.Contains(b, "reason") {
		t.Fatal("kept without a reason:", code, b)
	}
	if code, b := keep("root-token", map[string]any{"days": 31, "reason": "too long"}); code != 400 || !strings.Contains(b, "30 days") {
		t.Fatal("kept for longer than the installation allows:", code, b)
	}
	code, kb := keep("root-token", map[string]any{"days": 10, "reason": "the vendor looks at it next week"})
	b = []byte(kb)
	if code != 200 {
		t.Fatal("keeping:", code, string(b))
	}
	kept := f.capture("alice-token", capture)
	if d := time.Until(kept.ExpiresAt); d < 9*24*time.Hour || d > 10*24*time.Hour+time.Minute || kept.KeptBy != "root" || kept.KeptReason != "the vendor looks at it next week" {
		t.Fatalf("kept: expires in %s, by %q, because %q", d, kept.KeptBy, kept.KeptReason)
	}
	_, log := f.call("root-token", "GET", "/api/audit?limit=5&capture="+capture, nil)
	var entries []struct {
		Action string
		Detail map[string]any
	}
	if json.Unmarshal(log, &entries) != nil || len(entries) == 0 || entries[0].Action != "capture.keep" || entries[0].Detail["reason"] != "the vendor looks at it next week" || entries[0].Detail["until"] == nil {
		t.Fatalf("the audit log on keeping: %s", log)
	}
	// Released, it expires when it would have.
	if code, b := keep("root-token", map[string]any{"days": 0}); code != 200 {
		t.Fatal("releasing:", code, b)
	}
	released := f.capture("alice-token", capture)
	if !released.ExpiresAt.Equal(before) || released.KeptBy != "" || released.KeptReason != "" {
		t.Fatalf("released: expires %s (before %s), kept by %q", released.ExpiresAt, before, released.KeptBy)
	}
	if _, log := f.call("root-token", "GET", "/api/audit?limit=5&capture="+capture, nil); !strings.Contains(string(log), `"capture.release"`) {
		t.Fatalf("the audit log on releasing: %s", log)
	}
	// What the console offers: how long at the most.
	if _, me := f.call("root-token", "GET", "/api/me", nil); !strings.Contains(string(me), `"maxKeepDays":30`) {
		t.Fatalf("the hub does not say for how long a capture can be kept: %s", me)
	}
}
