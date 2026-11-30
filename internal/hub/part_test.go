package hub

import (
	"bytes"
	"errors"
	"testing"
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
		p := &part{w: &got, skip: int64(c.from), left: int64(c.length)}
		var err error
		for at := 0; at < len(file) && err == nil; at += c.piece {
			_, err = p.Write(file[at:min(at+c.piece, len(file))])
		}
		if !errors.Is(err, errPartDone) || !bytes.Equal(got.Bytes(), file[c.from:c.from+c.length]) {
			t.Errorf("%d bytes from %d in pieces of %d: %d bytes, %v", c.length, c.from, c.piece, got.Len(), err)
		}
	}
}
