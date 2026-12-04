package hub

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/s3utils"
)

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

func (s *S3Blobs) Put(ctx context.Context, key string, r io.Reader) (err error) {
	// The SDK uses a single PUT for Google endpoints, which do not support
	// the streaming signatures used to upload multipart data here.
	if s3utils.IsGoogleEndpoint(*s.client.EndpointURL()) {
		_, err := s.client.PutObject(ctx, s.bucket, key, r, -1, minio.PutObjectOptions{})
		return err
	}
	// Keep the SDK's part size and object capacity for unknown-length uploads.
	maxParts, partSize, _, err := minio.OptimalPartInfo(-1, 0)
	if err != nil {
		return err
	}
	core := minio.Core{Client: s.client}
	opts := minio.PutObjectOptions{}
	id, err := core.NewMultipartUpload(ctx, s.bucket, key, opts)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			// Match the SDK's cleanup window when a recording is canceled.
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
			defer cancel()
			if abortErr := core.AbortMultipartUpload(cleanup, s.bucket, key, id); abortErr != nil {
				err = errors.Join(err, abortErr)
			}
		}
	}()
	var parts []minio.CompletePart
	var buf s3Part
	for {
		limit := partSize
		if len(parts) == maxParts {
			// A single extra byte distinguishes an oversized stream from EOF.
			limit = 1
		}
		size, readErr := buf.fill(r, limit)
		if readErr != nil && readErr != io.EOF {
			return readErr
		}
		if size == 0 && len(parts) != 0 {
			break
		}
		if len(parts) == maxParts {
			return fmt.Errorf("S3 upload exceeds %d parts", maxParts)
		}
		part, err := core.PutObjectPart(ctx, s.bucket, key, id, len(parts)+1, io.NewSectionReader(buf, 0, size), size, minio.PutObjectPartOptions{})
		if err != nil {
			return err
		}
		parts = append(parts, minio.CompletePart{
			PartNumber:        part.PartNumber,
			ETag:              part.ETag,
			ChecksumCRC32:     part.ChecksumCRC32,
			ChecksumCRC32C:    part.ChecksumCRC32C,
			ChecksumCRC64NVME: part.ChecksumCRC64NVME,
			ChecksumMD5:       part.ChecksumMD5,
			ChecksumSHA1:      part.ChecksumSHA1,
			ChecksumSHA256:    part.ChecksumSHA256,
			ChecksumSHA512:    part.ChecksumSHA512,
			ChecksumXXHash64:  part.ChecksumXXHash64,
			ChecksumXXHash3:   part.ChecksumXXHash3,
			ChecksumXXHash128: part.ChecksumXXHash128,
		})
		if readErr == io.EOF {
			break
		}
	}
	_, err = core.CompleteMultipartUpload(ctx, s.bucket, key, id, parts, opts)
	return err
}

// A part is seekable so the SDK can replay a failed request. Allocate blocks
// as evidence arrives and reuse them for subsequent parts of the same upload.
type s3Part [][]byte

func (p *s3Part) fill(r io.Reader, limit int64) (int64, error) {
	var size int64
	for size < limit {
		block, offset := size/chunkSize, size%chunkSize
		if block == int64(len(*p)) {
			*p = append(*p, make([]byte, chunkSize))
		}
		end := min(int64(chunkSize), offset+limit-size)
		n, err := r.Read((*p)[block][offset:end])
		size += int64(n)
		if err != nil {
			return size, err
		}
	}
	return size, nil
}

func (p s3Part) ReadAt(dst []byte, off int64) (int, error) {
	var n int
	for n < len(dst) {
		block, offset := off/chunkSize, off%chunkSize
		if off < 0 || block >= int64(len(p)) {
			return n, io.EOF
		}
		read := copy(dst[n:], p[block][offset:])
		n += read
		off += int64(read)
	}
	return n, nil
}

func (s *S3Blobs) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	// The higher-level GetObject defers the request until the first read.
	body, _, _, err := (minio.Core{Client: s.client}).GetObject(ctx, s.bucket, key, minio.GetObjectOptions{})
	return body, err
}

func (s *S3Blobs) Head(ctx context.Context, key string) error {
	_, err := s.client.StatObject(ctx, s.bucket, key, minio.StatObjectOptions{})
	return err
}

func (s *S3Blobs) Delete(ctx context.Context, key string) error {
	return s.client.RemoveObject(ctx, s.bucket, key, minio.RemoveObjectOptions{})
}
