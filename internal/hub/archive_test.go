package hub_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"

	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"asservat.local/asservat/internal/coredesc"

	"asservat.local/asservat/internal/hub"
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
	recorded := f.capture("alice-token", capture)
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
		if dir != fmt.Sprintf("capture-%04d", recorded.Number) || !h.ModTime.Equal(recorded.CreatedAt.Round(time.Second)) {
			t.Fatalf("archive entry %q at %v for capture %d at %v", h.Name, h.ModTime, recorded.Number, recorded.CreatedAt)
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

func TestDownloadHeaders(t *testing.T) {
	const file = "api-1/app.log"
	content := []byte("a synthetic log line")
	var blobs countingBlobs
	f, capture, _ := viewed(t, map[string][]byte{file: content}, func(c *hub.Config) {
		blobs.Blobs = c.Blobs
		c.Blobs = &blobs
	})
	head := func(path, token string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodHead, f.url+"/api/captures/"+capture+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Range", "bytes=0-1")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if b, err := io.ReadAll(res.Body); err != nil || len(b) != 0 {
			t.Fatalf("HEAD %s body: %q, %v", path, b, err)
		}
		return res
	}
	sum := sha256.Sum256(content)
	checksum := hex.EncodeToString(sum[:])
	res := head("/artifacts/"+file, "alice-token")
	if res.StatusCode != 200 || res.ContentLength != int64(len(content)) || res.Header.Get("ETag") != `"`+checksum+`"` || res.Header.Get("Content-Range") != "" {
		t.Errorf("HEAD with Range: %d %v", res.StatusCode, res.Header)
	}
	before := blobs.gets.Load()
	res = head("/archive", "alice-token")
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/x-tar" || blobs.gets.Load() != before {
		t.Errorf("archive HEAD: %d %v, opened %d files", res.StatusCode, res.Header, blobs.gets.Load()-before)
	}
	for _, path := range []string{"/artifacts/" + file, "/archive"} {
		if res := head(path, "mallory-token"); res.StatusCode != 404 {
			t.Errorf("another user received headers for %s: %d", path, res.StatusCode)
		}
	}
	code, audit := f.call("root-token", "GET", "/api/audit?capture="+capture, nil)
	if code != http.StatusOK {
		t.Fatalf("capture audit: %d %s", code, audit)
	}
	for _, action := range []string{"artifact.headers", "capture.headers"} {
		if bytes.Count(audit, []byte(`"action":"`+action+`"`)) != 1 {
			t.Errorf("want one authorized %s entry in %s", action, audit)
		}
	}
	if bytes.Contains(audit, []byte(`.download"`)) {
		t.Error("header-only requests were recorded as evidence downloads")
	}
}

type beforeArchiveRead struct {
	hub.Blobs
	before func(context.Context) error
}

func (b *beforeArchiveRead) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if b.before != nil {
		before := b.before
		b.before = nil
		if err := before(ctx); err != nil {
			return nil, err
		}
	}
	return b.Blobs.Get(ctx, key)
}

func TestArchiveIncludesDescriptionReplacedWhileReadingCore(t *testing.T) {
	const core = "api-1/core.app"
	const report = core + coredesc.Suffix
	content := []byte("a new, longer synthetic description")
	var blobs beforeArchiveRead
	var store *hub.Store
	f, add, _ := viewFixture(t, func(c *hub.Config) {
		store, blobs.Blobs = c.Store, c.Blobs
		c.Blobs = &blobs
	})
	capture := add(map[string][]byte{core: bytes.Repeat([]byte("synthetic core"), 8192), report: []byte("old")})
	source := add(map[string][]byte{report: content})
	replacement, err := store.Artifact(t.Context(), source, report)
	if err != nil {
		t.Fatal(err)
	}
	// A viewer finishes describing the core after the archive listed the files.
	blobs.before = func(ctx context.Context) error {
		old, replaced, err := store.ReplaceArtifact(ctx, capture, replacement)
		if err != nil || !replaced {
			return fmt.Errorf("replace description: replaced=%v, error=%v", replaced, err)
		}
		return blobs.Delete(ctx, old)
	}
	code, body := f.call("alice-token", "GET", "/api/captures/"+capture+"/archive", nil)
	if code != 200 {
		t.Fatal(code)
	}
	files := map[string][]byte{}
	r := tar.NewReader(bytes.NewReader(body))
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		_, name, _ := strings.Cut(h.Name, "/")
		files[name], err = io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
	}
	sum := fmt.Sprintf("%x  %s\n", sha256.Sum256(content), report)
	if !bytes.Equal(files[report], content) || !bytes.Contains(files["SHA256SUMS"], []byte(sum)) {
		t.Fatal("the tar must contain the updated description and its checksum")
	}
}
