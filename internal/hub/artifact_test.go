package hub

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"asservat.local/asservat/internal/api"
)

func TestOneFileDoesNotLoadTheCapturesTasksAndFileList(t *testing.T) {
	ctx := t.Context()
	store := OpenTestStore(t)
	c := api.Capture{
		ID: uuid.NewString(), Requester: "owner", State: api.StateRunning, ExpiresAt: time.Now().Add(time.Hour),
		CaptureRequest: api.CaptureRequest{Cluster: "edge", Namespace: "fixture", Kind: api.KindPcap, Params: map[string]string{"payload": "true"}},
		Tasks:          []api.Task{{Pod: "pod", Node: "node", State: api.StateCompleted}},
	}
	if err := store.CreateCapture(ctx, c); err != nil {
		t.Fatal(err)
	}
	defer store.DeleteCapture(ctx, c.ID)
	if err := store.Share(ctx, c.ID, true); err != nil {
		t.Fatal(err)
	}
	a := storedArtifact{Artifact: api.Artifact{Name: "pod/trace.pcap"}, Blob: "fixture", Key: []byte("fixture")}
	if ok, err := store.AddArtifact(ctx, c.ID, a); !ok || err != nil {
		t.Fatalf("add file: %v, %v", ok, err)
	}
	h := Hub{Config: Config{Store: store}}
	got, file, err := h.visibleArtifact(ctx, User{Name: c.Requester}, c.ID, a.Name)
	if err != nil || file.Name != a.Name {
		t.Fatalf("file: %v, %v", file, err)
	}
	rec := got.Recording(api.KindPcap)
	if got.ID != c.ID || got.Requester != c.Requester || got.Cluster != c.Cluster || got.Namespace != c.Namespace || got.State != c.State || !got.Shared || rec == nil || rec.Params["payload"] != "true" {
		t.Fatalf("capture metadata for access and recording options: %+v", got)
	}
	if len(got.Tasks) != 0 || len(got.Artifacts) != 0 {
		t.Fatalf("single file lookup loaded %d tasks and %d file records", len(got.Tasks), len(got.Artifacts))
	}
}

type closingView struct {
	close   context.CancelFunc
	written int
}

func (v *closingView) Write(p []byte) (int, error) {
	v.written += len(p)
	v.close()
	return len(p), nil
}

func TestClosingViewStopsDecryptingVolumeArtifact(t *testing.T) {
	h := Hub{Config: Config{MasterKey: make([]byte, 32), Blobs: DirBlobs(t.TempDir())}}
	file, err := h.keep(t.Context(), "pod/capture.pcap", bytes.NewReader(make([]byte, 16*chunkSize)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	view := &closingView{close: cancel}
	err = h.plain(ctx, file, view)
	if !errors.Is(err, context.Canceled) || view.written != chunkSize {
		t.Fatalf("after closing the view: decrypted %d bytes, error %v; want one chunk and cancellation", view.written, err)
	}
}
