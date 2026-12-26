package graphstore

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// s3Server is an in-memory S3 endpoint for the real SDK client, so these tests
// run the SDK's own middleware stack (which fakes of the client interface
// skip: that is how a stack-build failure reached production). It behaves as
// the production bucket policy makes S3 behave for the worker role:
//   - a GET or HEAD of a missing key is 403, not 404 (s3:ListBucket is granted
//     only with an s3:prefix condition, which a GET does not carry);
//   - a PUT without a Content-Length is refused (411);
//   - If-None-Match: * and If-Match are enforced (412);
//   - a PUT whose x-amz-checksum-sha256 does not match its body is refused.
type s3Server struct {
	mu      sync.Mutex
	objects map[string][]byte
	etags   map[string]string
	seq     int
	puts    []*http.Request
}

func (s *s3Server) fail(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message></Error>`, code, code)
}

func (s *s3Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := r.URL.Path
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		body, ok := s.objects[key]
		if !ok {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			s.fail(w, http.StatusForbidden, "AccessDenied")
			return
		}
		w.Header().Set("ETag", s.etags[key])
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		if r.Method == http.MethodGet {
			_, _ = w.Write(body)
		}
	case http.MethodPut:
		if r.ContentLength < 0 || r.Header.Get("Content-Length") == "" && len(r.TransferEncoding) > 0 {
			s.fail(w, http.StatusLengthRequired, "MissingContentLength")
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || int64(len(body)) != r.ContentLength {
			s.fail(w, http.StatusBadRequest, "IncompleteBody")
			return
		}
		if want := r.Header.Get("X-Amz-Checksum-Sha256"); want != "" {
			sum := sha256.Sum256(body)
			if base64.StdEncoding.EncodeToString(sum[:]) != want {
				s.fail(w, http.StatusBadRequest, "BadDigest")
				return
			}
		}
		_, exists := s.objects[key]
		if r.Header.Get("If-None-Match") == "*" && exists {
			s.fail(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
		if m := r.Header.Get("If-Match"); m != "" && (!exists || s.etags[key] != m) {
			s.fail(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
		s.puts = append(s.puts, r)
		s.seq++
		s.objects[key] = body
		s.etags[key] = fmt.Sprintf(`"etag-%d"`, s.seq)
		w.Header().Set("ETag", s.etags[key])
	default:
		s.fail(w, http.StatusMethodNotAllowed, "MethodNotAllowed")
	}
}

func newS3Server(t *testing.T) (*s3Server, *s3.Client) {
	t.Helper()
	srv := &s3Server{objects: map[string][]byte{}, etags: map[string]string{}}
	hs := httptest.NewServer(srv)
	t.Cleanup(hs.Close)
	client := s3.NewFromConfig(aws.Config{
		Region:      "us-east-1",
		Credentials: credentials.NewStaticCredentialsProvider("AKIDPLACEHOLDER", "secret-placeholder", ""),
	}, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(hs.URL)
		o.UsePathStyle = true
	})
	return srv, client
}

// TestS3Mirror_RealSDKPublishesAndRestores drives the real S3 client through a
// first publish (no manifest yet, read as 403), a second publish (If-Match),
// and a restore on a fresh disk.
func TestS3Mirror_RealSDKPublishesAndRestores(t *testing.T) {
	ctx := context.Background()
	srv, client := newS3Server(t)
	m := NewS3SnapshotMirror(client, S3SnapshotConfig{Bucket: "bucket", Prefix: "graph/", KMSKeyID: "key-placeholder"})

	first := filepath.Join(t.TempDir(), "a.gz")
	builtA := time.Now().Add(-time.Minute).UTC()
	writeFixtureSnapshot(t, first, SchemaVersion, builtA)
	require.NoError(t, m.Publish(ctx, first, SnapshotInfo{SchemaVersion: SchemaVersion, BuiltAt: builtA}),
		"the first publish must succeed although the missing manifest reads as 403")
	require.Len(t, srv.puts, 2)
	obj, man := srv.puts[0], srv.puts[1]
	assert.True(t, strings.HasPrefix(obj.URL.Path, "/bucket/graph/snapshot-"), obj.URL.Path)
	assert.Positive(t, obj.ContentLength)
	assert.Equal(t, "*", obj.Header.Get("If-None-Match"))
	assert.NotEmpty(t, obj.Header.Get("X-Amz-Checksum-Sha256"))
	assert.Equal(t, "aws:kms", obj.Header.Get("X-Amz-Server-Side-Encryption"))
	assert.Equal(t, "key-placeholder", obj.Header.Get("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id"))
	assert.Equal(t, "/bucket/graph/manifest.json", man.URL.Path)
	assert.Equal(t, "*", man.Header.Get("If-None-Match"))

	second := filepath.Join(t.TempDir(), "b.gz")
	builtB := time.Now().UTC()
	writeFixtureSnapshot(t, second, SchemaVersion, builtB)
	etag := srv.etags["/bucket/graph/manifest.json"]
	require.NoError(t, m.Publish(ctx, second, SnapshotInfo{SchemaVersion: SchemaVersion, BuiltAt: builtB}))
	last := srv.puts[len(srv.puts)-1]
	assert.Equal(t, etag, last.Header.Get("If-Match"))

	// Re-publishing the same bytes loses If-None-Match on the object and
	// leaves the manifest alone.
	before := len(srv.puts)
	require.NoError(t, m.Publish(ctx, second, SnapshotInfo{SchemaVersion: SchemaVersion, BuiltAt: builtB}))
	assert.Len(t, srv.puts, before)

	dst := filepath.Join(t.TempDir(), "restored.gz")
	source, err := m.Restore(ctx, dst)
	require.NoError(t, err)
	assert.Equal(t, snapshotSourceS3, source)
	assert.Equal(t, readAll(t, second), readAll(t, dst))
}

// TestS3Mirror_RealSDKEmptyBucketIsMissing: a boot before anything is published
// sees 403 on the manifest and treats it as nothing published, so the caller
// rebuilds from ClickHouse without a restore failure.
func TestS3Mirror_RealSDKEmptyBucketIsMissing(t *testing.T) {
	_, client := newS3Server(t)
	m := NewS3SnapshotMirror(client, S3SnapshotConfig{Bucket: "bucket", Prefix: "graph/"})
	_, err := m.Restore(context.Background(), filepath.Join(t.TempDir(), "s.gz"))
	require.ErrorIs(t, err, ErrSnapshotMissing)
}

// TestS3Mirror_UnreadableManifestIsNeverOverwritten: a manifest that exists but
// reads as 403 (no s3:GetObject on it) is not replaced: the create is
// conditional, S3 refuses it, and the publish fails loudly after its attempts.
func TestS3Mirror_UnreadableManifestIsNeverOverwritten(t *testing.T) {
	ctx := context.Background()
	bucket := newFakeS3()
	bucket.set("graph/manifest.json", []byte(`{"writer":"someone else"}`))
	m := newS3SnapshotMirror(&deniedManifest{bucket}, S3SnapshotConfig{Bucket: "b", Prefix: "graph/"})
	path := filepath.Join(t.TempDir(), "s.gz")
	writeFixtureSnapshot(t, path, SchemaVersion, time.Now())
	require.Error(t, m.Publish(ctx, path, SnapshotInfo{SchemaVersion: SchemaVersion, BuiltAt: time.Now()}))
	assert.JSONEq(t, `{"writer":"someone else"}`, string(bucket.objects["graph/manifest.json"]))
}

// deniedManifest answers every manifest GET with 403.
type deniedManifest struct{ *fakeS3 }

func (d *deniedManifest) GetObject(ctx context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	if strings.HasSuffix(aws.ToString(in.Key), snapshotManifestName) {
		return nil, &smithy.GenericAPIError{Code: "AccessDenied"}
	}
	return d.fakeS3.GetObject(ctx, in, opts...)
}
