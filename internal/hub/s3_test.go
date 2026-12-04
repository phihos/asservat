package hub

import (
	"bytes"
	"crypto/rand"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// The S3 store streams an object of unknown size, reads it back and deletes
// it. Set ASSERVAT_TEST_S3 to "host:port,accessKey,secretKey" of an
// S3-compatible server reachable over HTTP.
func TestS3Blobs(t *testing.T) {
	parts := strings.Split(os.Getenv("ASSERVAT_TEST_S3"), ",")
	if len(parts) != 3 {
		t.Skip("ASSERVAT_TEST_S3 is not set")
	}
	const bucket = "asservat-test"
	client, err := minio.New(parts[0], &minio.Options{Creds: credentials.NewStaticV4(parts[1], parts[2], "")})
	if err != nil {
		t.Fatal(err)
	}
	if exists, err := client.BucketExists(t.Context(), bucket); err != nil {
		t.Fatal(err)
	} else if !exists {
		if err := client.MakeBucket(t.Context(), bucket, minio.MakeBucketOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	blobs, err := NewS3Blobs(parts[0], bucket, parts[1], parts[2], false)
	if err != nil {
		t.Fatal(err)
	}
	// A hub that starts is told whether its bucket is there.
	if err := blobs.Check(t.Context()); err != nil {
		t.Fatal("a bucket that is there:", err)
	}
	if missing, err := NewS3Blobs(parts[0], "asservat-no-such-bucket", parts[1], parts[2], false); err != nil || missing.Check(t.Context()) == nil {
		t.Fatal("a bucket that is not there is taken for one that is", err)
	} else {
		source := strings.NewReader("unread")
		if err := missing.Put(t.Context(), "object", source); err == nil || source.Len() != len("unread") {
			t.Fatalf("bucket refusal must precede reading the source: %v, %d bytes left", err, source.Len())
		}
	}
	data := make([]byte, 20<<20) // spans many upload buffer blocks
	rand.Read(data)
	// The S3 client accepts a short final multipart part. A recording
	// that reports a transfer error must still fail at the hub.
	h := Hub{Config: Config{MasterKey: make([]byte, 32), Blobs: blobs}}
	broken := io.MultiReader(bytes.NewReader(data), iotest.ErrReader(io.ErrUnexpectedEOF))
	a, err := h.keep(t.Context(), "pod/file", broken)
	if err == nil {
		blobs.Delete(t.Context(), a.Blob)
		t.Fatal("multipart storage accepted interrupted evidence")
	}
	if told(err).code != http.StatusBadRequest {
		t.Fatalf("interrupted transfer: %v", err)
	}
	// io.MultiReader hides the length, like an upload that is still recording.
	if err := blobs.Put(t.Context(), "object", io.MultiReader(bytes.NewReader(data))); err != nil {
		t.Fatal(err)
	}
	r, err := blobs.Get(t.Context(), "object")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	r.Close()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("read back", len(got), err)
	}
	if err := blobs.Delete(t.Context(), "object"); err != nil {
		t.Fatal(err)
	}
	if r, err := blobs.Get(t.Context(), "object"); err == nil {
		r.Close()
		t.Fatal("opening a deleted object succeeded")
	}
	if err := blobs.Head(t.Context(), "object"); err == nil {
		t.Fatal("a deleted object was reported available")
	}
	if err := blobs.Delete(t.Context(), "object"); err != nil {
		t.Fatal("deleting an absent object", err)
	}
}

// A small recording needs one block. Larger parts can be replayed and the
// last short part must expose only its own bytes when it reuses those blocks.
func TestS3PartBuffer(t *testing.T) {
	var part s3Part
	data := make([]byte, chunkSize+109)
	rand.Read(data)
	for _, want := range [][]byte{data[:1024], data, data[:17]} {
		n, err := part.fill(bytes.NewReader(want), 528<<20)
		if err != io.EOF || n != int64(len(want)) {
			t.Fatalf("fill returned %d, %v", n, err)
		}
		if len(want) == 1024 && len(part) != 1 {
			t.Fatalf("1 KiB of evidence allocated %d blocks", len(part))
		}
		reader := io.NewSectionReader(part, 0, n)
		for range 2 {
			got, err := io.ReadAll(reader)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("part replay: %d bytes, %v", len(got), err)
			}
			if _, err := reader.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
		}
	}
}
