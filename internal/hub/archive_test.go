package hub_test

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
)

// A capture goes home in one piece: a tar of its files as they are, in
// their own formats, with the list of their checksums. A capture of twenty
// pods has eighty files, and each was a download of its own. Who may not
// see the capture gets nothing, and the audit log says that it left.
func TestACaptureDownloadsAsOneArchive(t *testing.T) {
	files := map[string][]byte{"api-1/pod.json": []byte(`{"kind":"Pod"}`), "api-1/app.log": bytes.Repeat([]byte("a line of the log\n"), 5000), "api-1/events.json": []byte(`{"kind":"EventList"}`)}
	f, capture, _ := viewed(t, files)
	get := func(token string) (*http.Response, []byte) {
		t.Helper()
		req, _ := http.NewRequest("GET", f.url+"/api/captures/"+capture+"/archive", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res, body
	}
	res, body := get("alice-token")
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Disposition"), ".tar") {
		t.Fatalf("the archive: %d %s %s", res.StatusCode, res.Header.Get("Content-Disposition"), body)
	}
	got, sums := map[string][]byte{}, ""
	for r := tar.NewReader(bytes.NewReader(body)); ; {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		content, _ := io.ReadAll(r)
		// Everything lies in one directory that names the capture.
		dir, name, _ := strings.Cut(h.Name, "/")
		if !strings.HasPrefix(dir, "capture-") {
			t.Fatalf("%s lies outside the capture's directory", h.Name)
		}
		if name == "SHA256SUMS" {
			sums = string(content)
			continue
		}
		got[name] = content
	}
	if len(got) != len(files) {
		t.Fatalf("the archive holds %d files, want %d", len(got), len(files))
	}
	for name, want := range files {
		if !bytes.Equal(got[name], want) {
			t.Errorf("%s is not what was recorded", name)
		}
		sum := sha256.Sum256(want)
		if !strings.Contains(sums, hex.EncodeToString(sum[:])+"  "+name+"\n") {
			t.Errorf("the checksums do not list %s: %q", name, sums)
		}
	}
	if res, _ := get("mallory-token"); res.StatusCode != 404 {
		t.Fatal("someone else got the archive:", res.StatusCode)
	}
	if _, b := f.call("root-token", "GET", "/api/audit?limit=5", nil); !strings.Contains(string(b), `"capture.download"`) {
		t.Fatalf("the audit log does not say that the capture was downloaded: %s", b)
	}
}
