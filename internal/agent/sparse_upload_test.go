package agent

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"asservat.local/asservat/internal/holes"
)

type refusePackedUpload struct{}

func (refusePackedUpload) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Body.Close()
	return &http.Response{StatusCode: http.StatusInsufficientStorage, Body: io.NopCloser(strings.NewReader("store is full"))}, nil
}

func TestRefusedSparseUploadStopsPacking(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "core.fixture"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := file.Truncate(4 << 20); err != nil {
		t.Fatal(err)
	}
	if !holes.Sparse(file) {
		t.Skip("this file system keeps no holes")
	}
	a := Agent{HubURL: "http://hub.fixture", HTTP: &http.Client{Transport: refusePackedUpload{}}}
	// All goroutines created in the upload must exit when the hub refuses the body.
	synctest.Test(t, func(t *testing.T) {
		if err := a.upload(t.Context(), "capture", "pod", "core.fixture", file); err == nil {
			t.Fatal("expected storage refusal")
		}
	})
}
