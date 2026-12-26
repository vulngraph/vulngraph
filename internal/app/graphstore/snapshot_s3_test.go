package graphstore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeS3 is an in-memory bucket with S3's conditional-write semantics: a PUT
// with If-None-Match: * fails with 412 when the key exists, and one with
// If-Match fails with 412 unless the key's current ETag matches. Each call is
// atomic, as S3's are, so concurrent writers interleave between calls.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	etags   map[string]string
	puts    []*s3.PutObjectInput
	seq     int
	// beforePut runs before a PUT is applied, to model a racing writer.
	beforePut func(key string)
}

func newFakeS3() *fakeS3 {
	return &fakeS3{objects: map[string][]byte{}, etags: map[string]string{}}
}

func (f *fakeS3) set(key string, body []byte) {
	f.seq++
	f.objects[key] = body
	f.etags[key] = fmt.Sprintf(`"etag-%d"`, f.seq)
}

func (f *fakeS3) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, ok := f.objects[aws.ToString(in.Key)]
	if !ok {
		return nil, &types.NoSuchKey{}
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(body)), ETag: aws.String(f.etags[aws.ToString(in.Key)])}, nil
}

func (f *fakeS3) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	key := aws.ToString(in.Key)
	body, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.puts = append(f.puts, in)
	if f.beforePut != nil {
		f.beforePut(key)
	}
	_, exists := f.objects[key]
	if aws.ToString(in.IfNoneMatch) == "*" && exists {
		return nil, &smithy.GenericAPIError{Code: "PreconditionFailed"}
	}
	if m := aws.ToString(in.IfMatch); m != "" && (!exists || f.etags[key] != m) {
		return nil, &smithy.GenericAPIError{Code: "PreconditionFailed"}
	}
	f.set(key, body)
	return &s3.PutObjectOutput{ETag: aws.String(f.etags[key])}, nil
}

func (f *fakeS3) manifest(t *testing.T, prefix string) snapshotManifest {
	t.Helper()
	var m snapshotManifest
	require.NoError(t, json.Unmarshal(f.objects[prefix+snapshotManifestName], &m))
	return m
}

// readAll reads a whole file.
func readAll(t *testing.T, path string) []byte {
	t.Helper()
	fh, err := os.Open(path)
	require.NoError(t, err)
	defer func() { _ = fh.Close() }()
	b, err := io.ReadAll(fh)
	require.NoError(t, err)
	return b
}

func writeFixtureSnapshot(t *testing.T, path, schema string, builtAt time.Time) {
	t.Helper()
	assets, edges, _ := digestFixture()
	require.NoError(t, WriteSnapshot(path, GraphSnapshot{
		SchemaVersion: schema, BuiltAt: builtAt, Assets: assets, Edges: edges,
		ReachComplete: true, ExposureView: fixtureSweepView, EdgeFetchComplete: true, AssetFetchComplete: true,
	}))
}

func TestS3Mirror_PublishThenRestoreOnAFreshDisk(t *testing.T) {
	ctx := context.Background()
	bucket := newFakeS3()
	m := newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "/graph/", Writer: "task-a"})
	src := filepath.Join(t.TempDir(), "snapshot.gz")
	built := time.Now().UTC().Truncate(time.Second)
	writeFixtureSnapshot(t, src, SchemaVersion, built)

	require.NoError(t, m.Publish(ctx, src, SnapshotInfo{SchemaVersion: SchemaVersion, BuiltAt: built, Assets: 3, Edges: 2}))
	man := bucket.manifest(t, "graph/")
	assert.Equal(t, SchemaVersion, man.SchemaVersion)
	assert.True(t, strings.HasPrefix(man.Key, "graph/snapshot-"), man.Key)
	assert.Equal(t, "task-a", man.Writer)
	assert.True(t, built.Equal(man.BuiltAt))

	dst := filepath.Join(t.TempDir(), "sub", "snapshot.gz")
	source, err := m.Restore(ctx, dst)
	require.NoError(t, err)
	assert.Equal(t, snapshotSourceS3, source)
	assert.Equal(t, readAll(t, src), readAll(t, dst))

	source, err = m.Restore(ctx, dst)
	require.NoError(t, err)
	assert.Equal(t, snapshotSourceLocal, source, "a local file that already holds the published bytes is not downloaded again")
}

// TestS3Mirror_ManifestWritesAreConditional: the first manifest is created with
// If-None-Match: *, and every later one with If-Match on the ETag the writer
// read, so no writer replaces a manifest it did not see.
func TestS3Mirror_ManifestWritesAreConditional(t *testing.T) {
	ctx := context.Background()
	bucket := newFakeS3()
	m := newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "graph"})
	dir := t.TempDir()

	first := time.Now().Add(-time.Hour).UTC()
	writeFixtureSnapshot(t, filepath.Join(dir, "a.gz"), SchemaVersion, first)
	require.NoError(t, m.Publish(ctx, filepath.Join(dir, "a.gz"), SnapshotInfo{SchemaVersion: SchemaVersion, BuiltAt: first}))
	manifestPut := bucket.puts[len(bucket.puts)-1]
	assert.Equal(t, "graph/manifest.json", aws.ToString(manifestPut.Key))
	assert.Equal(t, "*", aws.ToString(manifestPut.IfNoneMatch))
	assert.Empty(t, aws.ToString(manifestPut.IfMatch))
	objectPut := bucket.puts[0]
	assert.Equal(t, "*", aws.ToString(objectPut.IfNoneMatch), "a content-addressed object is never overwritten")
	assert.NotEmpty(t, aws.ToString(objectPut.ChecksumSHA256), "S3 must verify the upload's checksum")
	etag := bucket.etags["graph/manifest.json"]

	second := time.Now().UTC()
	writeFixtureSnapshot(t, filepath.Join(dir, "b.gz"), SchemaVersion, second)
	require.NoError(t, m.Publish(ctx, filepath.Join(dir, "b.gz"), SnapshotInfo{SchemaVersion: SchemaVersion, BuiltAt: second}))
	manifestPut = bucket.puts[len(bucket.puts)-1]
	assert.Equal(t, etag, aws.ToString(manifestPut.IfMatch))
	assert.True(t, second.Equal(bucket.manifest(t, "graph/").BuiltAt))
}

// TestS3Mirror_LosingWriterStepsAsideForANewerBuild: two tasks race. The one
// whose conditional PUT loses re-reads the manifest, sees a newer build, and
// leaves it in place rather than overwriting it with an older one.
func TestS3Mirror_LosingWriterStepsAsideForANewerBuild(t *testing.T) {
	ctx := context.Background()
	bucket := newFakeS3()
	ours := newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "graph/", Writer: "ours"})
	dir := t.TempDir()
	older := time.Now().Add(-time.Minute).UTC()
	writeFixtureSnapshot(t, filepath.Join(dir, "ours.gz"), SchemaVersion, older)

	newer := time.Now().UTC()
	racer := snapshotManifest{SchemaVersion: SchemaVersion, Key: "graph/snapshot-" + strings.Repeat("a", 64) + ".gz",
		SHA256: strings.Repeat("a", 64), Size: 10, BuiltAt: newer, Writer: "racer"}
	raced := false
	bucket.beforePut = func(key string) {
		if key == "graph/manifest.json" && !raced {
			raced = true
			body, err := json.Marshal(racer)
			require.NoError(t, err)
			bucket.set(key, body)
		}
	}
	require.NoError(t, ours.Publish(ctx, filepath.Join(dir, "ours.gz"), SnapshotInfo{SchemaVersion: SchemaVersion, BuiltAt: older}))
	assert.Equal(t, "racer", bucket.manifest(t, "graph/").Writer, "an older build must never replace a newer published one")
}

// TestS3Mirror_LosingWriterRetriesOverAnOlderBuild: when the manifest that won
// the race is older than ours, the retry is conditional on the new ETag and wins.
func TestS3Mirror_LosingWriterRetriesOverAnOlderBuild(t *testing.T) {
	ctx := context.Background()
	bucket := newFakeS3()
	ours := newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "graph/", Writer: "ours"})
	dir := t.TempDir()
	built := time.Now().UTC()
	writeFixtureSnapshot(t, filepath.Join(dir, "ours.gz"), SchemaVersion, built)

	racer := snapshotManifest{SchemaVersion: SchemaVersion, Key: "graph/snapshot-" + strings.Repeat("b", 64) + ".gz",
		SHA256: strings.Repeat("b", 64), Size: 10, BuiltAt: built.Add(-time.Hour), Writer: "racer"}
	raced := false
	bucket.beforePut = func(key string) {
		if key == "graph/manifest.json" && !raced {
			raced = true
			body, err := json.Marshal(racer)
			require.NoError(t, err)
			bucket.set(key, body)
		}
	}
	require.NoError(t, ours.Publish(ctx, filepath.Join(dir, "ours.gz"), SnapshotInfo{SchemaVersion: SchemaVersion, BuiltAt: built}))
	assert.Equal(t, "ours", bucket.manifest(t, "graph/").Writer)
	last := bucket.puts[len(bucket.puts)-1]
	assert.NotEmpty(t, aws.ToString(last.IfMatch), "the retry must be conditional on the manifest it re-read")
}

// TestS3Mirror_ManifestContentionIsBounded: a manifest that changes under every
// attempt ends in an error, not an unconditional write or an endless loop.
func TestS3Mirror_ManifestContentionIsBounded(t *testing.T) {
	ctx := context.Background()
	bucket := newFakeS3()
	m := newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "graph/"})
	path := filepath.Join(t.TempDir(), "s.gz")
	built := time.Now().UTC()
	writeFixtureSnapshot(t, path, SchemaVersion, built)
	n := 0
	bucket.beforePut = func(key string) {
		if key == "graph/manifest.json" {
			n++
			body, err := json.Marshal(snapshotManifest{SchemaVersion: SchemaVersion, Key: "graph/snapshot-" + strings.Repeat("c", 64) + ".gz",
				SHA256: strings.Repeat("c", 64), Size: 1, BuiltAt: built.Add(-time.Duration(n) * time.Hour)})
			require.NoError(t, err)
			bucket.set(key, body)
		}
	}
	require.Error(t, m.Publish(ctx, path, SnapshotInfo{SchemaVersion: SchemaVersion, BuiltAt: built}))
	assert.Equal(t, snapshotManifestAttempts, n)
}

func TestS3Mirror_KMSKeyIsSentOnlyWhenConfigured(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "s.gz")
	writeFixtureSnapshot(t, path, SchemaVersion, time.Now())

	plain := newFakeS3()
	require.NoError(t, newS3SnapshotMirror(plain, S3SnapshotConfig{Bucket: "b"}).Publish(ctx, path, SnapshotInfo{BuiltAt: time.Now()}))
	for _, in := range plain.puts {
		assert.Empty(t, in.ServerSideEncryption, "no SSE headers: the bucket's default encryption applies")
		assert.Nil(t, in.SSEKMSKeyId)
	}

	kms := newFakeS3()
	require.NoError(t, newS3SnapshotMirror(kms, S3SnapshotConfig{Bucket: "b", KMSKeyID: "key-placeholder"}).Publish(ctx, path, SnapshotInfo{BuiltAt: time.Now()}))
	require.Len(t, kms.puts, 2)
	for _, in := range kms.puts {
		assert.Equal(t, types.ServerSideEncryptionAwsKms, in.ServerSideEncryption)
		assert.Equal(t, "key-placeholder", aws.ToString(in.SSEKMSKeyId))
	}
}

// TestS3Mirror_RestoreRejectsCorruptOrPartialObjects: an object whose bytes do
// not match the manifest's size and SHA-256 is never renamed into place.
func TestS3Mirror_RestoreRejectsCorruptOrPartialObjects(t *testing.T) {
	ctx := context.Background()
	for name, tamper := range map[string]func([]byte) []byte{
		"flipped byte": func(b []byte) []byte { c := bytes.Clone(b); c[len(c)/2] ^= 0xff; return c },
		"truncated":    func(b []byte) []byte { return bytes.Clone(b[:len(b)/2]) },
		"extended":     func(b []byte) []byte { return append(bytes.Clone(b), 0) },
	} {
		t.Run(name, func(t *testing.T) {
			bucket := newFakeS3()
			m := newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "graph/"})
			src := filepath.Join(t.TempDir(), "s.gz")
			writeFixtureSnapshot(t, src, SchemaVersion, time.Now())
			require.NoError(t, m.Publish(ctx, src, SnapshotInfo{SchemaVersion: SchemaVersion, BuiltAt: time.Now()}))
			key := bucket.manifest(t, "graph/").Key
			bucket.objects[key] = tamper(bucket.objects[key])

			dst := filepath.Join(t.TempDir(), "s.gz")
			_, err := m.Restore(ctx, dst)
			require.ErrorIs(t, err, ErrSnapshotCorrupt)
			_, statErr := os.Stat(dst)
			assert.True(t, os.IsNotExist(statErr), "a rejected object must not reach the local path")
			_, statErr = os.Stat(dst + ".restore")
			assert.True(t, os.IsNotExist(statErr), "the temporary download is removed")
		})
	}
}

func TestS3Mirror_RestoreRejectsABadManifest(t *testing.T) {
	ctx := context.Background()
	for name, body := range map[string]string{
		"not json":         "{",
		"no checksum":      `{"key":"graph/snapshot-.gz","size":10}`,
		"key not its hash": `{"key":"graph/other.gz","sha256":"` + strings.Repeat("d", 64) + `","size":10}`,
	} {
		t.Run(name, func(t *testing.T) {
			bucket := newFakeS3()
			bucket.set("graph/manifest.json", []byte(body))
			_, err := newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "graph/"}).Restore(ctx, filepath.Join(t.TempDir(), "s.gz"))
			require.ErrorIs(t, err, ErrSnapshotCorrupt)
		})
	}
	_, err := newS3SnapshotMirror(newFakeS3(), S3SnapshotConfig{Bucket: "b"}).Restore(ctx, filepath.Join(t.TempDir(), "s.gz"))
	require.ErrorIs(t, err, ErrSnapshotMissing)
}

// TestLoadFromSnapshot_ReplacementTaskWarmStartsFromTheMirror: the first task
// builds and publishes; a replacement task with an empty disk restores it and
// serves without a ClickHouse read.
func TestLoadFromSnapshot_ReplacementTaskWarmStartsFromTheMirror(t *testing.T) {
	ctx := context.Background()
	bucket := newFakeS3()
	assets, edges, sigs := digestFixture()

	first, err := Open(64, 0, filepath.Join(t.TempDir(), "snapshot.gz"))
	require.NoError(t, err)
	first.WithSnapshotMirror(newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "graph/"}))
	require.NoError(t, first.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))
	first.Close()
	require.Contains(t, bucket.objects, "graph/manifest.json", "a full build publishes its snapshot")

	second, err := Open(64, 0, filepath.Join(t.TempDir(), "snapshot.gz"))
	require.NoError(t, err)
	defer second.Close()
	second.WithSnapshotMirror(newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "graph/"}))
	require.NoError(t, second.LoadFromSnapshot(ctx, stubSignals{sigs}))
	assert.True(t, second.Ready())
	assert.Equal(t, int64(len(filterEngineAssets(assets, edges))), second.NodeCount())
}

// TestLoadFromSnapshot_CorruptMirrorFallsBackToRebuild: a corrupt published
// snapshot fails the warm start with ErrSnapshotCorrupt and leaves nothing
// served, so the worker's fallback rebuilds from ClickHouse.
func TestLoadFromSnapshot_CorruptMirrorFallsBackToRebuild(t *testing.T) {
	ctx := context.Background()
	bucket := newFakeS3()
	mirror := newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "graph/"})
	src := filepath.Join(t.TempDir(), "s.gz")
	writeFixtureSnapshot(t, src, SchemaVersion, time.Now())
	require.NoError(t, mirror.Publish(ctx, src, SnapshotInfo{SchemaVersion: SchemaVersion, BuiltAt: time.Now()}))
	key := bucket.manifest(t, "graph/").Key
	bucket.objects[key] = bucket.objects[key][:len(bucket.objects[key])-8]

	assets, edges, sigs := digestFixture()
	svc, err := Open(64, 0, filepath.Join(t.TempDir(), "snapshot.gz"))
	require.NoError(t, err)
	defer svc.Close()
	svc.WithSnapshotMirror(mirror)
	err = svc.LoadFromSnapshot(ctx, stubSignals{sigs})
	require.ErrorIs(t, err, ErrSnapshotCorrupt)
	require.False(t, svc.Ready(), "a corrupt snapshot must never be served")

	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))
	assert.True(t, svc.Ready())
}

// TestLoadFromSnapshot_MirrorSchemaMismatchRejected: a published snapshot from
// another SchemaVersion is rejected exactly like a local one (no in-place
// migration), while still arming the fidelity baseline (case 1).
func TestLoadFromSnapshot_MirrorSchemaMismatchRejected(t *testing.T) {
	ctx := context.Background()
	bucket := newFakeS3()
	mirror := newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "graph/"})
	src := filepath.Join(t.TempDir(), "s.gz")
	writeFixtureSnapshot(t, src, "fp-previous-release", time.Now())
	require.NoError(t, mirror.Publish(ctx, src, SnapshotInfo{SchemaVersion: "fp-previous-release", BuiltAt: time.Now()}))

	svc, err := Open(64, 0, filepath.Join(t.TempDir(), "snapshot.gz"))
	require.NoError(t, err)
	defer svc.Close()
	svc.WithSnapshotMirror(mirror)
	require.ErrorIs(t, svc.LoadFromSnapshot(ctx, stubSignals{nil}), ErrSnapshotStale)
	assert.False(t, svc.Ready())
	baseline, _ := svc.fidelity.snapshotState(time.Now())
	assert.False(t, baseline.empty(), "the old snapshot's shape still arms the fidelity baseline (case 1)")
}

// TestLoadFromSnapshot_MirrorTooOldRejected: snapshotMaxAge applies to a
// restored snapshot as to a local one.
func TestLoadFromSnapshot_MirrorTooOldRejected(t *testing.T) {
	ctx := context.Background()
	bucket := newFakeS3()
	mirror := newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "graph/"})
	src := filepath.Join(t.TempDir(), "s.gz")
	old := time.Now().Add(-snapshotMaxAge - time.Hour)
	writeFixtureSnapshot(t, src, SchemaVersion, old)
	require.NoError(t, mirror.Publish(ctx, src, SnapshotInfo{SchemaVersion: SchemaVersion, BuiltAt: old}))

	svc, err := Open(64, 0, filepath.Join(t.TempDir(), "snapshot.gz"))
	require.NoError(t, err)
	defer svc.Close()
	svc.WithSnapshotMirror(mirror)
	require.ErrorIs(t, svc.LoadFromSnapshot(ctx, stubSignals{nil}), ErrSnapshotStale)
	assert.False(t, svc.Ready())
}

// TestLoadFromSnapshot_EmptyMirrorKeepsTheLocalSnapshot: nothing published yet
// (a new bucket) leaves the local file in charge, as without a mirror.
func TestLoadFromSnapshot_EmptyMirrorKeepsTheLocalSnapshot(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "snapshot.gz")
	writeFixtureSnapshot(t, path, SchemaVersion, time.Now())
	_, _, sigs := digestFixture()

	svc, err := Open(64, 0, path)
	require.NoError(t, err)
	defer svc.Close()
	svc.WithSnapshotMirror(newS3SnapshotMirror(newFakeS3(), S3SnapshotConfig{Bucket: "b"}))
	require.NoError(t, svc.LoadFromSnapshot(ctx, stubSignals{sigs}))
	assert.True(t, svc.Ready())
}

// TestLoadFromSnapshot_LocalModeUnchanged: with no mirror the local file is the
// only snapshot, written by a build and read at boot, as before.
func TestLoadFromSnapshot_LocalModeUnchanged(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "snapshot.gz")
	assets, edges, sigs := digestFixture()
	first, err := Open(64, 0, path)
	require.NoError(t, err)
	require.NoError(t, first.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))
	first.Close()

	second, err := Open(64, 0, path)
	require.NoError(t, err)
	defer second.Close()
	require.NoError(t, second.LoadFromSnapshot(ctx, stubSignals{sigs}))
	assert.True(t, second.Ready())

	cold, err := Open(64, 0, filepath.Join(t.TempDir(), "snapshot.gz"))
	require.NoError(t, err)
	defer cold.Close()
	require.ErrorIs(t, cold.LoadFromSnapshot(ctx, stubSignals{sigs}), ErrSnapshotMissing)
}
