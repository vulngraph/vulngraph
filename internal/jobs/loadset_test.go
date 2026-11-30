package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/loadset"
	"github.com/vulngraph/vulngraph/internal/app/loadset/loadsettest"
)

// writeOnlyAssetRepo accepts the upserts a job makes. Any other repo call is a
// nil-interface panic, which is the point: these tests cover writes only.
type writeOnlyAssetRepo struct{ asset.Repo }

func (writeOnlyAssetRepo) UpsertAssets(context.Context, []asset.Asset) error { return nil }
func (writeOnlyAssetRepo) UpsertEdges(context.Context, []asset.Edge) error   { return nil }
func (writeOnlyAssetRepo) ByIDs(context.Context, []string) ([]asset.Asset, error) {
	return nil, nil
}

func markedAssets() (*asset.Service, *loadset.Service) {
	marker := loadset.NewService(loadsettest.NewRepo())
	return asset.NewService(writeOnlyAssetRepo{}).WithLoadSetMarker(marker), marker
}

func loadSetVersion(t *testing.T, m *loadset.Service) uint64 {
	t.Helper()
	st, err := m.State(context.Background())
	require.NoError(t, err)
	require.False(t, st.WritesOpen, "no job may leave an intent open after it returned")
	return st.Version
}

// sweepingCorrelator publishes its edges the way correlate.Service does: in
// pages, through the asset service, under the context it was called with.
type sweepingCorrelator struct {
	assets *asset.Service
	pages  [][]asset.Edge
	err    error // returned after the pages are written
}

func (c *sweepingCorrelator) publish(ctx context.Context) (int, error) {
	n := 0
	for _, page := range c.pages {
		if err := c.assets.IngestEdges(ctx, page); err != nil {
			return 0, err
		}
		n += len(page)
	}
	return n, c.err
}
func (c *sweepingCorrelator) Correlate(ctx context.Context) (int, error) { return c.publish(ctx) }
func (c *sweepingCorrelator) PartialCorrelate(ctx context.Context, _ []string) (int, error) {
	return c.publish(ctx)
}

func derivedEdge(src, dst, via string) asset.Edge {
	return asset.Edge{SrcID: src, SrcType: "ec2_instance", DstID: dst, DstType: "iam_role",
		EdgeType: "can_access", Properties: map[string]string{"origin": "correlate", "via": via}}
}

func TestCorrelateWorker_FullSweepMovesTheMarkerOnlyWhenItsEdgeSetChanged(t *testing.T) {
	assets, marker := markedAssets()
	e1, e2, e3 := derivedEdge("a", "r1", "x"), derivedEdge("b", "r1", "x"), derivedEdge("c", "r2", "x")
	c := &sweepingCorrelator{assets: assets, pages: [][]asset.Edge{{e1, e2}, {e3}}}
	w := &CorrelateWorker{correlate: c, loadSet: assets}
	full := correlateJob(time.Now(), nil)

	require.NoError(t, w.Work(t.Context(), full))
	first := loadSetVersion(t, marker)
	require.Equal(t, uint64(2), first, "the first sweep's edges are a change")

	// The every-30-minutes case: the same edges, re-stamped, in another order.
	c.pages = [][]asset.Edge{{e3}, {e2, e1}}
	require.NoError(t, w.Work(t.Context(), full))
	assert.Equal(t, first, loadSetVersion(t, marker), "a sweep that re-stamps the same edge set must not move the marker")

	c.pages = [][]asset.Edge{{e1, e2}, {derivedEdge("c", "r2", "y")}}
	require.NoError(t, w.Work(t.Context(), full))
	assert.Equal(t, first+1, loadSetVersion(t, marker), "one changed edge property moves it")

	c.pages = [][]asset.Edge{{e1, e2}}
	require.NoError(t, w.Work(t.Context(), full))
	assert.Equal(t, first+2, loadSetVersion(t, marker), "an edge the sweep stopped deriving moves it")
}

func TestCorrelateWorker_PartialSweepAlwaysMovesTheMarker(t *testing.T) {
	assets, marker := markedAssets()
	edges := []asset.Edge{derivedEdge("a", "r1", "x")}
	c := &sweepingCorrelator{assets: assets, pages: [][]asset.Edge{edges}}
	w := &CorrelateWorker{correlate: c, loadSet: assets}
	require.NoError(t, w.Work(t.Context(), correlateJob(time.Now(), nil)))
	base := loadSetVersion(t, marker)

	// A partial sweep rewrites a subset: whether its rows were already current
	// is not known here, so it always counts as a change.
	require.NoError(t, w.Work(t.Context(), correlateJob(time.Now(), []string{"a"})))
	assert.Equal(t, base+1, loadSetVersion(t, marker))

	require.NoError(t, w.Work(t.Context(), correlateJob(time.Now(), nil)))
	assert.Equal(t, base+2, loadSetVersion(t, marker),
		"the full sweep after a partial one cannot compare itself with the full sweep before it")
	require.NoError(t, w.Work(t.Context(), correlateJob(time.Now(), nil)))
	assert.Equal(t, base+2, loadSetVersion(t, marker))
}

// A sweep that fails after publishing some pages has changed graph_edges.
func TestCorrelateWorker_FailedSweepMovesTheMarker(t *testing.T) {
	assets, marker := markedAssets()
	edges := []asset.Edge{derivedEdge("a", "r1", "x")}
	c := &sweepingCorrelator{assets: assets, pages: [][]asset.Edge{edges}}
	w := &CorrelateWorker{correlate: c, loadSet: assets}
	require.NoError(t, w.Work(t.Context(), correlateJob(time.Now(), nil)))
	base := loadSetVersion(t, marker)

	c.err = errors.New("publish interrupted")
	require.Error(t, w.Work(t.Context(), correlateJob(time.Now(), nil)))
	assert.Equal(t, base+1, loadSetVersion(t, marker))

	c.err = nil
	require.NoError(t, w.Work(t.Context(), correlateJob(time.Now(), nil)))
	assert.Equal(t, base+2, loadSetVersion(t, marker), "the failed sweep's digest is unknown")
}

// What SyncWorker does on every sweep of a stable connector: write every
// collected asset with a fresh LastSeen, every edge, and the CIEM edges.
func TestConnectorSyncRestampDoesNotMoveTheMarker(t *testing.T) {
	assets, marker := markedAssets()
	ctx := context.Background()
	collected := []asset.Asset{
		{ID: "i-1", Type: "ec2_instance", Name: "web", Metadata: map[string]string{"public": "true"}},
		{ID: "r-1", Type: "iam_role", Name: "role", RiskScore: 40},
	}
	edges := []asset.Edge{{SrcID: "i-1", SrcType: "ec2_instance", DstID: "r-1", DstType: "iam_role", EdgeType: "assumes"}}
	ciem := []asset.Edge{{SrcID: "r-1", SrcType: "iam_role", DstID: "r-2", DstType: "iam_role", EdgeType: "can_escalate_to"}}
	sync := func(connector string, at time.Time, collected []asset.Asset, edges []asset.Edge) {
		require.NoError(t, assets.Ingest(connectorLoadSet(ctx, connector), restampLastSeen(collected, at), edges))
		require.NoError(t, assets.IngestEdges(ciemLoadSet(ctx, connector), ciem))
	}
	now := time.Now()
	sync("c1", now, collected, edges)
	first := loadSetVersion(t, marker)
	require.Equal(t, uint64(3), first, "inventory and CIEM edges are two sets")

	sync("c1", now.Add(2*time.Hour), collected, edges)
	sync("c1", now.Add(4*time.Hour), []asset.Asset{collected[1], collected[0]}, edges)
	assert.Equal(t, first, loadSetVersion(t, marker), "a restamp-only sync must not move the marker")

	changed := []asset.Asset{collected[0], {ID: "r-1", Type: "iam_role", Name: "role", RiskScore: 70}}
	sync("c1", now.Add(6*time.Hour), changed, edges)
	assert.Equal(t, first+1, loadSetVersion(t, marker), "a changed asset moves it; the unchanged CIEM set does not")

	sync("c1", now.Add(8*time.Hour), changed, nil)
	assert.Equal(t, first+2, loadSetVersion(t, marker), "an edge the connector stopped reporting moves it")

	sync("c2", now, collected, edges)
	assert.Equal(t, first+4, loadSetVersion(t, marker), "another connector is compared with its own history")
}

func TestImageRestampBatchesAreSeparateSets(t *testing.T) {
	assets, marker := markedAssets()
	ctx := context.Background()
	batch0 := []asset.Edge{{SrcID: "img-1", DstID: "pkg-1", EdgeType: "runs_package"}}
	batch1 := []asset.Edge{{SrcID: "img-2", DstID: "pkg-2", EdgeType: "runs_package"}}
	restamp := func() {
		require.NoError(t, assets.IngestEdges(imageRestampLoadSet(ctx, 0), batch0))
		require.NoError(t, assets.IngestEdges(imageRestampLoadSet(ctx, 1), batch1))
	}
	restamp()
	first := loadSetVersion(t, marker)
	restamp()
	assert.Equal(t, first, loadSetVersion(t, marker), "re-writing the edges read back from ClickHouse is a restamp")
}

// Writers with no stable set to compare (an image scan, a package inventory
// submission, a verified CI role) go through the plain calls and always move
// the marker.
func TestUnkeyedJobWritesMoveTheMarker(t *testing.T) {
	assets, marker := markedAssets()
	ctx := context.Background()
	role := []asset.Asset{{ID: "arn:role", Type: "iam_role"}}
	edge := []asset.Edge{{SrcID: "repo", DstID: "arn:role", EdgeType: "federated_access"}}
	base := loadSetVersion(t, marker)
	require.NoError(t, assets.Ingest(ctx, role, edge))
	require.NoError(t, assets.Ingest(ctx, role, edge))
	assert.Equal(t, base+2, loadSetVersion(t, marker))
}
