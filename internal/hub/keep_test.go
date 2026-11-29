package hub_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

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
	before := f.capture("alice-token", capture).ExpiresAt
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
	code, b := keep("root-token", map[string]any{"days": 10, "reason": "the vendor looks at it next week"})
	if code != 200 {
		t.Fatal("keeping:", code, b)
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
	// To the second: the day was counted by the hub's clock, now by the database's.
	if d := released.ExpiresAt.Sub(before); d < -time.Second || d > time.Second || released.KeptBy != "" || released.KeptReason != "" {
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
