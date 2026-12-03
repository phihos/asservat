package hub

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"
)

// What fails inside the hub is in its log, not in an answer: a database's
// or a store's words name queries and paths.
func TestInternalErrorsAreNotTold(t *testing.T) {
	for _, err := range []error{errors.New(`pq: relation "captures" at /data/blobs/x`), fmt.Errorf("read: %w", context.DeadlineExceeded)} {
		if said := told(err).msg; said != "internal error" {
			t.Errorf("told %q", said)
		}
	}
	if said := told(errStatus{422, "the file is binary"}).msg; said != "the file is binary" {
		t.Errorf("the hub's own word became %q", said)
	}
}

// When a capture stops being shared, what colleagues have open of it
// closes; what its requester and administrators have open stays, since
// they see it shared or not.
func TestUnsharingEndsColleaguesViews(t *testing.T) {
	ended := map[string]bool{}
	v := views{open: map[string]*view{}}
	for who, shared := range map[string]bool{"alice": false, "root": false, "bob": true} {
		v.open[who] = &view{user: who, sources: []viewSource{{"c", shared}}, end: func() { ended[who] = true }}
	}
	v.open["other"] = &view{user: "bob", sources: []viewSource{{"d", true}}, end: func() { ended["other"] = true }}
	v.open["comparison"] = &view{sources: []viewSource{{"d", false}, {"c", true}}, end: func() { ended["comparison"] = true }}
	v.open["owned base"] = &view{sources: []viewSource{{"d", true}, {"c", false}}, end: func() { ended["owned base"] = true }}
	v.endOf("c", true)
	if ended["alice"] || ended["root"] || !ended["bob"] || ended["other"] || !ended["comparison"] || ended["owned base"] {
		t.Fatal(ended)
	}
	v.endOf("c", false)
	if !ended["alice"] || !ended["root"] || ended["other"] || !ended["owned base"] {
		t.Fatal("deleting the capture left views of it open", ended)
	}
}

type refusingBlobs struct{ Blobs }

func (refusingBlobs) Put(context.Context, string, io.Reader) error {
	return errors.New("The specified bucket does not exist: evidence at minio.infra.svc:9000")
}
func (refusingBlobs) Delete(context.Context, string) error { return nil }

// An evidence store that does not take a file, as a bucket that is not
// there, is said as that: a recording then tells its user what failed, not
// "500 internal error". The store's own words stay in the hub's log.
func TestAStoreThatTakesNoFileIsSaid(t *testing.T) {
	h := &Hub{Config: Config{Blobs: refusingBlobs{}, MasterKey: bytes.Repeat([]byte{7}, 32)}}
	_, err := h.keep(context.Background(), "api-1/app.log", strings.NewReader("a line\n"))
	said := told(err)
	// Not 502, 503 or 504: with those an agent waits for the hub to come back.
	if said.code != http.StatusInsufficientStorage || !strings.Contains(said.msg, "evidence store") || strings.Contains(said.msg, "minio") {
		t.Fatalf("told %d %q", said.code, said.msg)
	}
	// Who stopped waiting is not told that the store failed.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.keep(ctx, "api-1/app.log", strings.NewReader("a line\n")); told(err).code == http.StatusInsufficientStorage {
		t.Fatalf("a request that was given up is told %q", told(err).msg)
	}
}

// A store can stop taking a packed core before encryption reaches the end
// of the upload. The goroutine validating the packed bytes must finish too.
func TestRefusedPackedUploadReturnsStorageError(t *testing.T) {
	h := &Hub{Config: Config{Blobs: refusingBlobs{}, MasterKey: bytes.Repeat([]byte{7}, 32)}}
	const size = 4 * chunkSize
	var packed bytes.Buffer
	packed.WriteString("ASVHOLE1")
	for _, word := range []uint64{0, size} {
		binary.Write(&packed, binary.BigEndian, word)
	}
	packed.Write(make([]byte, size))
	for _, word := range []uint64{size, 0} {
		binary.Write(&packed, binary.BigEndian, word)
	}

	result := make(chan error, 1)
	go func() {
		_, err := h.kept(t.Context(), "pod/core.fixture", &packed, true)
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, errStoreFailed) {
			t.Fatalf("refused upload: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("packed upload did not return after the evidence store refused it")
	}
}

// A client that goes away while it is answered is no failure of the hub's,
// however that shows: as a request that was called off, or as the client's
// connection that was reset or closed while the hub wrote to it. A
// connection of the hub's own that is reset, to its database or its store,
// is a failure.
func TestAClientThatGoesAwayIsNoFailure(t *testing.T) {
	client := &net.TCPAddr{IP: net.ParseIP("10.42.0.121"), Port: 50914}
	store := &net.TCPAddr{IP: net.ParseIP("10.42.9.9"), Port: 9000}
	r := httptest.NewRequest("GET", "/api/captures", nil)
	r.RemoteAddr = client.String()
	reset := func(to net.Addr, errno syscall.Errno) error {
		return fmt.Errorf("send the file: %w", &net.OpError{Op: "write", Net: "tcp", Addr: to, Err: os.NewSyscallError("write", errno)})
	}
	for _, err := range []error{reset(client, syscall.ECONNRESET), reset(client, syscall.EPIPE)} {
		if !clientGone(err, r) {
			t.Errorf("%v is taken for a failure", err)
		}
	}
	for _, err := range []error{reset(store, syscall.ECONNRESET), errors.New("the database closed the connection"), nil} {
		if clientGone(err, r) {
			t.Errorf("%v is taken for a client that went away", err)
		}
	}
	// What fails for a reason of its own while the client leaves is a failure all the same; the calling off
	// itself is none, and is told so where errors are told.
	called, off := context.WithCancel(context.Background())
	off()
	if clientGone(errors.New("the database closed the connection"), r.WithContext(called)) {
		t.Error("a failure of the hub's own is hidden by a client that left at that moment")
	}
	if said := told(fmt.Errorf("read: %w", context.Canceled)); said.code != 499 {
		t.Errorf("a request that was called off is reported as %d", said.code)
	}
}

func TestRefusedStorageDoesNotWaitForQuietSource(t *testing.T) {
	h := &Hub{Config: Config{Blobs: refusingBlobs{}, MasterKey: make([]byte, 32)}}
	for _, packed := range []bool{false, true} {
		t.Run(fmt.Sprintf("packed=%v", packed), func(t *testing.T) {
			source, writer := io.Pipe()
			defer writer.Close()
			defer source.Close()
			done := make(chan error, 1)
			go func() { _, err := h.kept(t.Context(), "pod/file", source, packed); done <- err }()
			select {
			case err := <-done:
				if !errors.Is(err, errStoreFailed) {
					t.Fatalf("got %v, want the storage refusal", err)
				}
			case <-time.After(time.Second):
				t.Fatal("storage refused the upload, but the hub is waiting for its source")
			}
		})
	}
}

func TestInterruptedUploadDoesNotLeavePartialEvidence(t *testing.T) {
	dir := t.TempDir()
	h := &Hub{Config: Config{Blobs: DirBlobs(dir), MasterKey: make([]byte, 32)}}
	src := io.MultiReader(strings.NewReader("incomplete synthetic recording"), iotest.ErrReader(io.ErrUnexpectedEOF))
	if _, err := h.keep(t.Context(), "pod/app.log", src); err == nil || told(err).code != http.StatusBadRequest {
		t.Errorf("truncated transfer: got %v, want a bad request", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("partial blobs left behind: %v, %v", files, err)
	}
}
