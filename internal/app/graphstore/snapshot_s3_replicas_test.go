package graphstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Two engine replicas publish to one bucket at once, many times over. The
// conditional writes leave exactly one manifest, naming a complete object
// whose bytes match it, and never older than any build whose publish
// returned: a replica that loses a race re-reads and steps aside for a newer
// build, and retries over an older one.
func TestS3Mirror_TwoReplicasPublishOneManifestAndNoTornFile(t *testing.T) {
	ctx := context.Background()
	bucket := newFakeS3()
	base := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	const rounds = 20

	var mu sync.Mutex
	var newestPublished time.Time
	var wg sync.WaitGroup
	for r, writer := range []string{"replica-a", "replica-b"} {
		m := newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "graph/", Writer: writer})
		dir := t.TempDir()
		for i := range rounds {
			writeFixtureSnapshot(t, filepath.Join(dir, fmt.Sprintf("s-%d.gz", i)), SchemaVersion, base.Add(time.Duration(2*i+r)*time.Second))
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range rounds {
				built := base.Add(time.Duration(2*i+r) * time.Second)
				path := filepath.Join(dir, fmt.Sprintf("s-%d.gz", i))
				// A publish may give up under contention (it is best-effort);
				// only one that returned nil promises the manifest is this new.
				if err := m.Publish(ctx, path, SnapshotInfo{SchemaVersion: SchemaVersion, BuiltAt: built}); err == nil {
					mu.Lock()
					if built.After(newestPublished) {
						newestPublished = built
					}
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()

	manifests := 0
	for key, body := range bucket.objects {
		switch {
		case strings.HasSuffix(key, snapshotManifestName):
			manifests++
		case strings.HasPrefix(key, "graph/snapshot-"):
			sum := sha256.Sum256(body)
			assert.Equal(t, "graph/snapshot-"+hex.EncodeToString(sum[:])+".gz", key, "every object holds exactly the bytes its name hashes")
		}
	}
	require.Equal(t, 1, manifests)
	man := bucket.manifest(t, "graph/")
	obj, ok := bucket.objects[man.Key]
	require.True(t, ok, "the manifest names an object that exists")
	sum := sha256.Sum256(obj)
	require.Equal(t, man.SHA256, hex.EncodeToString(sum[:]))
	require.EqualValues(t, man.Size, len(obj))
	require.False(t, man.BuiltAt.Before(newestPublished), "the manifest never goes back past a build that published")

	// A third replica warm-starts from what they left.
	dst := filepath.Join(t.TempDir(), "snapshot.gz")
	_, err := newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "graph/"}).Restore(ctx, dst)
	require.NoError(t, err)
	snap, err := ReadSnapshot(dst, SchemaVersion)
	require.NoError(t, err)
	require.True(t, man.BuiltAt.Equal(snap.BuiltAt))
}

// Each replica publishes after its own full build, and a new replica
// warm-starts from the shared manifest instead of reading ClickHouse.
func TestReplicasPublishTheirOwnBuildsAndWarmStartFromTheMirror(t *testing.T) {
	ctx := context.Background()
	bucket := newFakeS3()
	open := func() *Service {
		svc, err := Open(64, 0, filepath.Join(t.TempDir(), "snapshot.gz"))
		require.NoError(t, err)
		t.Cleanup(svc.Close)
		return svc.WithSnapshotMirror(newS3SnapshotMirror(bucket, S3SnapshotConfig{Bucket: "b", Prefix: "graph/"}))
	}
	a, b := open(), open()
	start := time.Now()
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, svc := range []*Service{a, b} {
		// Each replica reads its own copy of the load set, as each reads ClickHouse.
		assets, edges, sigs := digestFixture()
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs})
		}()
	}
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	man := bucket.manifest(t, "graph/")
	require.False(t, man.BuiltAt.Before(start.UTC().Truncate(time.Second)), "the manifest names one of these builds")
	require.Equal(t, a.NodeCount(), b.NodeCount())

	c := open()
	_, _, sigs := digestFixture()
	require.NoError(t, c.LoadFromSnapshot(ctx, stubSignals{sigs}))
	require.True(t, c.Ready())
	require.Equal(t, a.NodeCount(), c.NodeCount())
}
