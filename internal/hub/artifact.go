package hub

import (
	"context"
	"errors"
	"io"
	"os"

	"asservat.local/asservat/internal/api"
	"asservat.local/asservat/internal/holes"
)

// visibleArtifact looks up a file after checking access to its capture.
func (h *Hub) visibleArtifact(ctx context.Context, u User, id, name string) (api.Capture, storedArtifact, error) {
	c, err := h.loadVisible(ctx, u, id, h.Store.captureForFile)
	if err != nil {
		return c, storedArtifact{}, err
	}
	a, err := h.Store.Artifact(ctx, c.ID, name)
	return c, a, err
}

// plain writes an artifact, decrypted, to w.
func (h *Hub) plain(ctx context.Context, a storedArtifact, w io.Writer) error {
	blob, key, err := h.openArtifact(ctx, a, false)
	if err != nil {
		return err
	}
	defer blob.Close()
	return unpacked(ctx, w, blob, key, a.Packed)
}

// plainFile writes an artifact to the open file and closes it before a tool
// reads it. The caller owns the name and removes it when the tool is ready.
func (h *Hub) plainFile(ctx context.Context, a storedArtifact, file *os.File) (err error) {
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
	}()
	return h.plain(ctx, a, file)
}

// openArtifact checks the key and storage before a download commits its headers.
// A metadata-only request leaves the object body unopened.
func (h *Hub) openArtifact(ctx context.Context, a storedArtifact, metadataOnly bool) (io.ReadCloser, []byte, error) {
	key, err := unwrapKey(h.MasterKey, a.Key)
	if err != nil {
		return nil, nil, err
	}
	if metadataOnly {
		return nil, nil, h.Blobs.Head(ctx, a.Blob)
	}
	blob, err := h.Blobs.Get(ctx, a.Blob)
	return blob, key, err
}

// unpacked writes a stored file, decrypted, to w: as it is stored, or, of
// a core that is stored without its holes, the file with them. Into a
// file the holes stay holes; in a stream they are zeros.
func unpacked(ctx context.Context, w io.Writer, blob io.Reader, key []byte, packed bool) error {
	if !packed {
		return decrypt(ctx, w, blob, key)
	}
	plain, decrypted := io.Pipe()
	go func() { decrypted.CloseWithError(decrypt(ctx, decrypted, blob, key)) }()
	_, err := holes.Unpack(w, plain)
	plain.CloseWithError(err)
	return err
}

// window keeps max bytes after skipping the first skip bytes: a part of a
// stored file, which is read from its beginning.
type window struct {
	w         io.Writer
	skip, max int64
}

// full reports whether the window has all the bytes it keeps. The reading
// is ended with an error then, which a reader may wrap or replace: this
// tells that it was the end that was wanted.
func (s *window) full() bool { return s.max == 0 }

// Writers may read these zeros concurrently. io.Writer requires them to
// leave the supplied bytes unchanged.
var windowZeros [32 << 10]byte

// Skip takes zeros of a hole (holes.Skipper): those before the window are
// passed over at once, however many, and those in it are written.
func (s *window) Skip(zeros int64) error {
	if before := min(zeros, s.skip); before > 0 {
		s.skip -= before
		zeros -= before
	}
	for zeros > 0 {
		n, err := s.Write(windowZeros[:min(zeros, int64(len(windowZeros)))])
		zeros -= int64(n)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *window) Write(p []byte) (int, error) {
	skipped := min(s.skip, int64(len(p)))
	s.skip -= skipped
	p = p[skipped:]
	if len(p) == 0 {
		return int(skipped), nil
	}
	if s.max == 0 {
		return int(skipped), errWindowFull
	}
	p = p[:min(int64(len(p)), s.max)]
	written, err := s.w.Write(p)
	consumed := int(skipped) + written
	if err != nil {
		return consumed, err
	}
	if written != len(p) {
		return consumed, io.ErrShortWrite
	}
	s.max -= int64(written)
	if s.full() {
		return consumed, errWindowFull
	}
	return consumed, nil
}

// errWindowFull ends the decryption once the requested bytes are read.
var errWindowFull = errors.New("window full")
