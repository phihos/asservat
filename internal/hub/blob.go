package hub

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// Blobs stores encrypted artifact bytes under opaque keys.
type Blobs interface {
	Put(ctx context.Context, key string, r io.Reader) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
}

// DirBlobs keeps blobs as files in one directory, for example a volume.
type DirBlobs string

func (d DirBlobs) Put(_ context.Context, key string, r io.Reader) error {
	f, err := os.Create(filepath.Join(string(d), key))
	if err != nil {
		return err
	}
	if _, err = io.Copy(f, r); err != nil {
		f.Close()
		os.Remove(f.Name())
		return err
	}
	return f.Close()
}

func (d DirBlobs) Get(_ context.Context, key string) (io.ReadCloser, error) {
	return os.Open(filepath.Join(string(d), key))
}

func (d DirBlobs) Delete(_ context.Context, key string) error {
	err := os.Remove(filepath.Join(string(d), key))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// S3Blobs keeps blobs in a bucket of an S3-compatible object store.
type S3Blobs struct {
	client *minio.Client
	bucket string
}

func NewS3Blobs(endpoint, bucket, accessKey, secretKey string, secure bool) (*S3Blobs, error) {
	c, err := minio.New(endpoint, &minio.Options{Creds: credentials.NewStaticV4(accessKey, secretKey, ""), Secure: secure})
	if err != nil {
		return nil, err
	}
	return &S3Blobs{client: c, bucket: bucket}, nil
}

// Check asks the server whether the bucket is there, for a hub that starts
// to say at once what every upload would otherwise fail on later.
func (s *S3Blobs) Check(ctx context.Context) error {
	exists, err := s.client.BucketExists(ctx, s.bucket)
	if err == nil && !exists {
		err = fmt.Errorf("the bucket %q does not exist", s.bucket)
	}
	return err
}

func (s *S3Blobs) Put(ctx context.Context, key string, r io.Reader) error {
	// The size is unknown while an agent still records: -1 streams multipart.
	_, err := s.client.PutObject(ctx, s.bucket, key, r, -1, minio.PutObjectOptions{})
	return err
}

func (s *S3Blobs) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	return s.client.GetObject(ctx, s.bucket, key, minio.GetObjectOptions{})
}

func (s *S3Blobs) Delete(ctx context.Context, key string) error {
	return s.client.RemoveObject(ctx, s.bucket, key, minio.RemoveObjectOptions{})
}

// Artifacts are encrypted before they reach the blob store: each one with its
// own random AES-256 key, which is stored wrapped by the hub's master key.
// The stream is a sequence of AES-GCM sealed chunks, each preceded by its
// length. The nonce counts chunks and the last chunk carries a marker as
// associated data, so reordered or truncated streams fail to open.

const chunkSize = 64 << 10

// Each stream reuses the storage for its chunk counter and final-chunk marker.
type chunkAuth struct {
	nonce [12]byte
	final [1]byte
}

func (a *chunkAuth) set(index uint64, last bool) {
	binary.BigEndian.PutUint64(a.nonce[4:], index)
	a.final[0] = 0
	if last {
		a.final[0] = 1
	}
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// wrapKey seals an artifact key with the master key.
func wrapKey(master, key []byte) ([]byte, error) {
	aead, err := newGCM(master)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, key, nil), nil
}

func unwrapKey(master, wrapped []byte) ([]byte, error) {
	aead, err := newGCM(master)
	if err != nil {
		return nil, err
	}
	if len(wrapped) < aead.NonceSize() {
		return nil, errors.New("wrapped key too short")
	}
	return aead.Open(nil, wrapped[:aead.NonceSize()], wrapped[aead.NonceSize():], nil)
}

// encrypted seals chunks as the store reads them. If a store stops reading,
// nothing waits for more input from the recording.
func encrypted(src io.Reader, key []byte) (*sealedReader, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return &sealedReader{
		source: bufio.NewReaderSize(src, chunkSize+1),
		aead:   aead,
		frame:  make([]byte, 4, 4+chunkSize+aead.Overhead()),
	}, nil
}

type sealedReader struct {
	source         *bufio.Reader
	aead           cipher.AEAD
	auth           chunkAuth
	index          uint64
	frame, pending []byte
	err            error
}

func (r *sealedReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(r.pending) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		// One byte of lookahead distinguishes a full final chunk from a
		// full chunk followed by more data. Only a clean EOF ends a file.
		plain, err := r.source.Peek(chunkSize + 1)
		r.err = err
		switch err {
		case nil:
			plain = plain[:chunkSize]
		case io.EOF:
		default:
			// A bare ErrUnexpectedEOF means a short final part to the
			// multipart uploader. This error came from the recording.
			r.err = fmt.Errorf("read recording: %w", err)
			return 0, r.err
		}
		r.auth.set(r.index, err == io.EOF)
		r.index++
		r.pending = r.aead.Seal(r.frame, r.auth.nonce[:], plain, r.auth.final[:])
		binary.BigEndian.PutUint32(r.pending[:4], uint32(len(r.pending)-4))
		r.source.Discard(len(plain))
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

// decrypt copies the opened chunks of src to dst.
func decrypt(ctx context.Context, dst io.Writer, src io.Reader, key []byte) error {
	aead, err := newGCM(key)
	if err != nil {
		return err
	}
	var auth chunkAuth
	var size, nextSize [4]byte
	if _, err := io.ReadFull(src, size[:]); err != nil {
		return err
	}
	// One buffer serves every chunk, which is opened in place.
	buf := make([]byte, chunkSize+aead.Overhead())
	for i := uint64(0); ; i++ {
		// A viewer can close while its file is being prepared locally.
		// Neither the volume nor the scratch file observes the request.
		if err := ctx.Err(); err != nil {
			return err
		}
		n := binary.BigEndian.Uint32(size[:])
		if n > chunkSize+uint32(aead.Overhead()) {
			return errors.New("corrupt artifact")
		}
		sealed := buf[:n]
		if _, err := io.ReadFull(src, sealed); err != nil {
			return err
		}
		_, err := io.ReadFull(src, nextSize[:])
		last := err == io.EOF
		if err != nil && !last {
			return err
		}
		auth.set(i, last)
		plain, err := aead.Open(sealed[:0], auth.nonce[:], sealed, auth.final[:])
		if err != nil {
			return errors.New("corrupt artifact")
		}
		if _, err := dst.Write(plain); err != nil {
			return err
		}
		if last {
			return nil
		}
		size = nextSize
	}
}
