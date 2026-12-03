package hub_test

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"asservat.local/asservat/internal/hub"
)

func TestRetryingAnAlreadyStoredUpload(t *testing.T) {
	const file = "api-1/trace.log"
	const original = "first trace"
	dir := t.TempDir()
	f, id, _ := viewed(t, map[string][]byte{file: []byte(original)}, func(c *hub.Config) { c.Blobs = hub.DirBlobs(dir) })
	for _, tc := range []struct {
		body string
		want int
	}{
		{original, http.StatusOK},
		{"other trace", http.StatusConflict},
	} {
		req, err := http.NewRequest(http.MethodPut, f.url+"/agent/captures/"+id+"/artifacts/"+file, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer join-token-of-the-cluster-with-viewed-files-0123456789")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != tc.want {
			t.Errorf("repeat upload %q: HTTP %d, want %d", tc.body, res.StatusCode, tc.want)
		}
	}
	code, body := f.call("alice-token", "GET", "/api/captures/"+id+"/artifacts/"+file, nil)
	if code != 200 || string(body) != original {
		t.Errorf("download after retries: HTTP %d, %q", code, body)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("stored blobs after retries: %d, %v", len(files), err)
	}
}
