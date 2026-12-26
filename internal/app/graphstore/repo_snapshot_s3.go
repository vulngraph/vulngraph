package graphstore

// repo_snapshot_s3.go — the snapshot mirror on S3, so a replacement task
// (a new Fargate task starts with empty ephemeral storage) warm-starts from the
// last published graph instead of rebuilding from ClickHouse.
//
// Layout under the prefix:
//
//	snapshot-<sha256>.gz   the snapshot file, content-addressed and immutable
//	manifest.json          which snapshot is current, with its checksum
//
// A writer uploads the object first (If-None-Match: *, so the same bytes are
// never rewritten), then swaps the manifest with a conditional PUT: If-Match on
// the ETag it read, or If-None-Match: * when there was none. A writer that loses
// the race re-reads, and steps aside when the manifest already names a build
// at least as new as its own. A reader only ever follows the manifest to a
// complete object, and the object's size and SHA-256 are checked against the
// manifest before it is renamed into place, so a reader never sees a
// half-written snapshot. The manifest carries no acceptance decision: the
// restored file goes through ReadSnapshot's SchemaVersion check and
// snapshotMaxAge exactly like a local one.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	snapshotManifestName = "manifest.json"
	// snapshotManifestMaxBytes bounds the manifest read: it is a few hundred
	// bytes, and a larger object is not one this code wrote.
	snapshotManifestMaxBytes = 64 << 10
	// snapshotManifestAttempts bounds the read-compare-swap loop when another
	// writer keeps winning the conditional PUT.
	snapshotManifestAttempts = 3
)

// s3SnapshotAPI is the part of the S3 client the mirror uses.
type s3SnapshotAPI interface {
	GetObject(ctx context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	PutObject(ctx context.Context, in *s3.PutObjectInput, opts ...func(*s3.Options)) (*s3.PutObjectOutput, error)
}

// snapshotManifest names the current snapshot object.
type snapshotManifest struct {
	SchemaVersion string    `json:"schema_version"`
	Key           string    `json:"key"`
	SHA256        string    `json:"sha256"`
	Size          int64     `json:"size"`
	BuiltAt       time.Time `json:"built_at"`
	NodeCount     int       `json:"node_count"`
	EdgeCount     int       `json:"edge_count"`
	Writer        string    `json:"writer"`
}

// S3SnapshotConfig locates the mirror.
type S3SnapshotConfig struct {
	Bucket string
	Prefix string
	// KMSKeyID, when set, is sent as the SSE-KMS key on every PUT. Empty sends
	// no encryption headers, so the bucket's default encryption applies.
	KMSKeyID string
	// Writer names this task in the manifest (its hostname), for an operator.
	Writer string
}

// S3SnapshotMirror publishes and restores the snapshot file in one bucket prefix.
// It never deletes: superseded objects are left to the bucket's lifecycle rules.
type S3SnapshotMirror struct {
	client s3SnapshotAPI
	bucket string
	prefix string // "" or ending in "/"
	kmsKey string
	writer string
}

// NewS3SnapshotMirror mirrors snapshots to s3://Bucket/Prefix/.
func NewS3SnapshotMirror(client *s3.Client, cfg S3SnapshotConfig) *S3SnapshotMirror {
	return newS3SnapshotMirror(client, cfg)
}

func newS3SnapshotMirror(client s3SnapshotAPI, cfg S3SnapshotConfig) *S3SnapshotMirror {
	prefix := strings.Trim(cfg.Prefix, "/")
	if prefix != "" {
		prefix += "/"
	}
	return &S3SnapshotMirror{client: client, bucket: cfg.Bucket, prefix: prefix, kmsKey: cfg.KMSKeyID, writer: cfg.Writer}
}

// encrypt sets the SSE-KMS headers when a key is configured.
func (m *S3SnapshotMirror) encrypt(in *s3.PutObjectInput) *s3.PutObjectInput {
	if m.kmsKey != "" {
		in.ServerSideEncryption = types.ServerSideEncryptionAwsKms
		in.SSEKMSKeyId = aws.String(m.kmsKey)
	}
	return in
}

func (m *S3SnapshotMirror) manifestKey() string { return m.prefix + snapshotManifestName }

func (m *S3SnapshotMirror) objectKey(sum string) string { return m.prefix + "snapshot-" + sum + ".gz" }

// Publish uploads the snapshot file at localPath and points the manifest at it.
// The file is streamed from disk, never held in memory.
func (m *S3SnapshotMirror) Publish(ctx context.Context, localPath string, info SnapshotInfo) error {
	f, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("Publish: open: %w", err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return fmt.Errorf("Publish: hash: %w", err)
	}
	if st, err := f.Stat(); err != nil || st.Size() != size {
		return fmt.Errorf("Publish: %s changed while it was hashed", localPath)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("Publish: rewind: %w", err)
	}
	raw := h.Sum(nil)
	sum := hex.EncodeToString(raw)
	key := m.objectKey(sum)
	_, err = m.client.PutObject(ctx, m.encrypt(&s3.PutObjectInput{
		Bucket:        aws.String(m.bucket),
		Key:           aws.String(key),
		Body:          f,
		ContentLength: aws.Int64(size),
		ContentType:   aws.String("application/gzip"),
		// S3 recomputes the SHA-256 and rejects a body that does not match, so
		// a torn upload never becomes an object.
		ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		ChecksumSHA256:    aws.String(base64.StdEncoding.EncodeToString(raw)),
		IfNoneMatch:       aws.String("*"),
	}))
	// The key is the content hash, so a lost If-None-Match race means the
	// object already holds exactly these bytes.
	if err != nil && !isS3ConditionFailed(err) {
		return fmt.Errorf("Publish: object %s: %w", key, err)
	}
	return m.swapManifest(ctx, snapshotManifest{
		SchemaVersion: info.SchemaVersion,
		Key:           key,
		SHA256:        sum,
		Size:          size,
		BuiltAt:       info.BuiltAt.UTC(),
		NodeCount:     info.Assets,
		EdgeCount:     info.Edges,
		Writer:        m.writer,
	})
}

// swapManifest points the manifest at next unless it already names a build at
// least as new. Every write is conditional on the manifest this call read.
func (m *S3SnapshotMirror) swapManifest(ctx context.Context, next snapshotManifest) error {
	body, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("Publish: manifest: %w", err)
	}
	for range snapshotManifestAttempts {
		cur, etag, err := m.readManifest(ctx)
		switch {
		case errors.Is(err, ErrSnapshotMissing):
			etag = ""
		case errors.Is(err, ErrSnapshotCorrupt) && etag != "":
			// Replace an unreadable manifest, still conditionally.
		case err != nil:
			return fmt.Errorf("Publish: %w", err)
		case cur.SHA256 == next.SHA256:
			return nil
		case cur.BuiltAt.After(next.BuiltAt):
			log.FromContext(ctx).Info().Time("published_built_at", cur.BuiltAt).Time("built_at", next.BuiltAt).
				Msg("graphstore: a newer snapshot is already published — keeping it")
			return nil
		}
		in := &s3.PutObjectInput{
			Bucket:        aws.String(m.bucket),
			Key:           aws.String(m.manifestKey()),
			Body:          bytes.NewReader(body),
			ContentLength: aws.Int64(int64(len(body))),
			ContentType:   aws.String("application/json"),
		}
		if etag == "" {
			in.IfNoneMatch = aws.String("*")
		} else {
			in.IfMatch = aws.String(etag)
		}
		_, err = m.client.PutObject(ctx, m.encrypt(in))
		if err == nil {
			return nil
		}
		if !isS3ConditionFailed(err) {
			return fmt.Errorf("Publish: manifest: %w", err)
		}
	}
	return fmt.Errorf("Publish: the manifest changed under each of %d attempts", snapshotManifestAttempts)
}

// readManifest returns the current manifest and its ETag. ErrSnapshotMissing
// when there is none; ErrSnapshotCorrupt (with the ETag, so a writer can
// replace it) when it does not parse or does not describe an object this
// mirror writes.
func (m *S3SnapshotMirror) readManifest(ctx context.Context) (snapshotManifest, string, error) {
	out, err := m.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(m.bucket), Key: aws.String(m.manifestKey())})
	if err != nil {
		if isS3NotFound(err) {
			return snapshotManifest{}, "", ErrSnapshotMissing
		}
		// S3 answers a GET of a missing key with 403 unless the caller holds
		// s3:ListBucket for it, and a ListBucket grant conditioned on s3:prefix
		// does not cover a GET. Read it as "no manifest visible": a writer then
		// creates one with If-None-Match: *, which S3 refuses with 412 if one
		// does exist, so an unreadable manifest is never overwritten.
		if isS3AccessDenied(err) {
			return snapshotManifest{}, "", fmt.Errorf("readManifest: %w: %s answered 403 (no manifest yet, or no s3:GetObject on it)", ErrSnapshotMissing, m.manifestKey())
		}
		return snapshotManifest{}, "", fmt.Errorf("readManifest: %w", err)
	}
	defer func() { _ = out.Body.Close() }()
	etag := aws.ToString(out.ETag)
	raw, err := io.ReadAll(io.LimitReader(out.Body, snapshotManifestMaxBytes+1))
	if err != nil {
		return snapshotManifest{}, "", fmt.Errorf("readManifest: %w", err)
	}
	if len(raw) > snapshotManifestMaxBytes {
		return snapshotManifest{}, etag, fmt.Errorf("readManifest: %w: manifest over %d bytes", ErrSnapshotCorrupt, snapshotManifestMaxBytes)
	}
	var man snapshotManifest
	if err := json.Unmarshal(raw, &man); err != nil {
		return snapshotManifest{}, etag, fmt.Errorf("readManifest: %w: %v", ErrSnapshotCorrupt, err)
	}
	if sum, err := hex.DecodeString(man.SHA256); err != nil || len(sum) != sha256.Size || man.Size <= 0 || man.Key != m.objectKey(man.SHA256) {
		return snapshotManifest{}, etag, fmt.Errorf("readManifest: %w: manifest names no valid snapshot", ErrSnapshotCorrupt)
	}
	return man, etag, nil
}

// Restore writes the published snapshot to localPath and returns where the file
// came from: "local" when localPath already holds the published bytes, else
// "s3". The object is streamed to a temporary file and renamed over localPath
// only after its size and SHA-256 match the manifest; on any failure localPath
// is left as it was.
func (m *S3SnapshotMirror) Restore(ctx context.Context, localPath string) (string, error) {
	man, _, err := m.readManifest(ctx)
	if err != nil {
		return "", fmt.Errorf("Restore: %w", err)
	}
	if sum, size, err := hashFile(localPath); err == nil && sum == man.SHA256 && size == man.Size {
		return snapshotSourceLocal, nil
	}
	out, err := m.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(m.bucket), Key: aws.String(man.Key)})
	if err != nil {
		if isS3NotFound(err) {
			return "", fmt.Errorf("Restore: the manifest names %s, which is gone: %w", man.Key, ErrSnapshotMissing)
		}
		return "", fmt.Errorf("Restore: %w", err)
	}
	defer func() { _ = out.Body.Close() }()
	if err := os.MkdirAll(filepath.Dir(localPath), 0o750); err != nil {
		return "", fmt.Errorf("Restore: mkdir: %w", err)
	}
	tmp := localPath + ".restore"
	if err := writeVerified(tmp, out.Body, man); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("Restore: %s: %w", man.Key, err)
	}
	if err := os.Rename(tmp, localPath); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("Restore: rename: %w", err)
	}
	return snapshotSourceS3, nil
}

// writeVerified copies body to path and checks it against the manifest. At most
// Size+1 bytes are read, so an oversized body is caught without reading all of it.
func writeVerified(path string, body io.Reader, man snapshotManifest) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create: %w", err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(body, man.Size+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	if n != man.Size {
		return fmt.Errorf("%w: %d bytes, manifest says %d", ErrSnapshotCorrupt, n, man.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != man.SHA256 {
		return fmt.Errorf("%w: sha256 %s, manifest says %s", ErrSnapshotCorrupt, got, man.SHA256)
	}
	return nil
}

// hashFile returns the hex SHA-256 and size of the file at path.
func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// isS3NotFound reports a missing key (404).
func isS3NotFound(err error) bool {
	var nsk *types.NoSuchKey
	if errors.As(err, &nsk) {
		return true
	}
	var api smithy.APIError
	if errors.As(err, &api) && (api.ErrorCode() == "NoSuchKey" || api.ErrorCode() == "NotFound") {
		return true
	}
	return s3Status(err) == http.StatusNotFound
}

// isS3AccessDenied reports a 403.
func isS3AccessDenied(err error) bool {
	var api smithy.APIError
	if errors.As(err, &api) && api.ErrorCode() == "AccessDenied" {
		return true
	}
	return s3Status(err) == http.StatusForbidden
}

// s3Status is the HTTP status of a failed S3 call, 0 when there was no response.
func s3Status(err error) int {
	var re *smithyhttp.ResponseError
	if errors.As(err, &re) {
		return re.HTTPStatusCode()
	}
	return 0
}

// isS3ConditionFailed reports a conditional write that lost: 412
// PreconditionFailed, or 409 ConditionalRequestConflict when two conditional
// writes to one key overlap.
func isS3ConditionFailed(err error) bool {
	var api smithy.APIError
	return errors.As(err, &api) && (api.ErrorCode() == "PreconditionFailed" || api.ErrorCode() == "ConditionalRequestConflict")
}
