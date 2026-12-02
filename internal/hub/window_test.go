package hub

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
)

// A part of a file is what lies between two of its bytes, however the
// file is written to it: in the pieces in which it is stored, which the
// part's borders do not follow.
func TestPartOfAFileAcrossItsPieces(t *testing.T) {
	file := make([]byte, 300_000)
	for i := range file {
		file[i] = byte(i * 7)
	}
	for _, c := range []struct{ from, length, piece int }{{0, 300_000, chunkSize}, {100_000, 70_000, chunkSize}, {65_536, 1, chunkSize}, {299_999, 1, 4096}, {5, 131_072, 1000}} {
		var got bytes.Buffer
		p := &window{w: &got, skip: int64(c.from), max: int64(c.length)}
		var err error
		for at := 0; at < len(file) && err == nil; at += c.piece {
			_, err = p.Write(file[at:min(at+c.piece, len(file))])
		}
		if !errors.Is(err, errWindowFull) || !p.full() || !bytes.Equal(got.Bytes(), file[c.from:c.from+c.length]) {
			t.Errorf("%d bytes from %d in pieces of %d: %d bytes, %v", c.length, c.from, c.piece, got.Len(), err)
		}
	}
}

// A hole before the part is passed over at once, however large, and what
// of it lies in the part is zeros. After the part's end nothing is taken.
func TestPartOfAFileThatBeginsInAHole(t *testing.T) {
	var got bytes.Buffer
	p := &window{w: &got, skip: 1 << 40, max: 3}
	if err := p.Skip(1<<40 + 2); err != nil || got.String() != "\x00\x00" {
		t.Fatalf("a part that begins in a hole: %q %v", got.String(), err)
	}
	if _, err := p.Write([]byte("end")); !errors.Is(err, errWindowFull) || got.String() != "\x00\x00e" || !p.full() {
		t.Fatalf("the part's end: %q %v", got.String(), err)
	}
	if _, err := p.Write([]byte("more")); !errors.Is(err, errWindowFull) || got.Len() != 3 {
		t.Fatalf("after the part's end: %q %v", got.String(), err)
	}
}

// A capture from before a request could hold several recordings names its
// kind at the top of the request: a search finds it by that kind and by
// the kind's name, as it finds the others.
func TestASearchFindsACaptureInTheShortForm(t *testing.T) {
	dsn := os.Getenv("ASSERVAT_TEST_DSN")
	if dsn == "" {
		t.Skip("ASSERVAT_TEST_DSN is not set")
	}
	ctx := context.Background()
	store, err := OpenStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	id, who := uuid.NewString(), "finder-"+uuid.NewString()[:8]
	if _, err := store.db.Exec(ctx, `INSERT INTO captures(id, requester, cluster, request, sensitive, state, expires_at) VALUES ($1, $2, 'c', $3, false, 'Completed', now() + interval '1 hour')`,
		id, who, `{"cluster":"c","namespace":"payments","workload":"Deployment/api","kind":"pcap"}`); err != nil {
		t.Fatal(err)
	}
	defer store.db.Exec(ctx, `DELETE FROM captures WHERE id = $1`, id)
	for _, words := range [][]string{{"pcap"}, {"network", "traffic", "payments"}} {
		found, err := store.Captures(ctx, who, nil, time.Now().Add(time.Hour), 0, 10, words, nil)
		if err != nil || len(found) != 1 || found[0].ID != id {
			t.Errorf("looking for %v: %v, %d captures", words, err, len(found))
		}
	}
	if found, _ := store.Captures(ctx, who, nil, time.Now().Add(time.Hour), 0, 10, []string{"strace"}, nil); len(found) != 0 {
		t.Errorf("it is found by a kind that it is not: %d", len(found))
	}
}

// A writer reports the input bytes it consumed, including skipped bytes.
func TestWindowWriteCount(t *testing.T) {
	var out bytes.Buffer
	w := window{w: &out, skip: 2, max: 3}
	n, err := w.Write([]byte("0123456789"))
	if n != 5 || !errors.Is(err, errWindowFull) || out.String() != "234" {
		t.Fatalf("consumed %d bytes, wrote %q, error %v", n, out.String(), err)
	}
}

func BenchmarkWindowSkip(b *testing.B) {
	for name, skip := range map[string]int64{"before range": 4096, "inside range": 0} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				w := window{w: io.Discard, skip: skip, max: 8192}
				if err := w.Skip(4096); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
