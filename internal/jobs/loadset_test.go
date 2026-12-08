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
// assetWrites, when set, counts the UpsertAssets calls.
type writeOnlyAssetRepo struct {
	asset.Repo
	assetWrites *int
}

func (r writeOnlyAssetRepo) UpsertAssets(context.Context, []asset.Asset) error {
	if r.assetWrites != nil {
		*r.assetWrites++
	}
	return nil
}
func (writeOnlyAssetRepo) UpsertEdges(context.Context, []asset.Edge) error { return nil }

// CountAssetsWrittenSince answers the restamp probe: this store never loses a
// row it accepted.
func (writeOnlyAssetRepo) CountAssetsWrittenSince(_ context.Context, ids []string, _ time.Time) (int, error) {
	return len(ids), nil
}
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

// What SyncWorker does on every sweep of a stable connector: hand every
// collected asset with a fresh LastSeen, every edge, and the CIEM edges to the
// asset service. None of it moves the marker, and the inventory is written
// again only once the stored rows have reached asset.RestampWriteInterval.
func TestConnectorSyncRestampDoesNotMoveTheMarker(t *testing.T) {
	var writes int
	store := loadsettest.NewRepo()
	marker := loadset.NewService(store)
	assets := asset.NewService(writeOnlyAssetRepo{assetWrites: &writes}).WithLoadSetMarker(marker)
	ctx := context.Background()
	collected := []asset.Asset{
		{ID: "i-1", Type: "ec2_instance", Name: "web", Metadata: map[string]string{"public": "true"}},
		{ID: "r-1", Type: "iam_role", Name: "role", RiskScore: 40},
	}
	edges := []asset.Edge{{SrcID: "i-1", SrcType: "ec2_instance", DstID: "r-1", DstType: "iam_role", EdgeType: "assumes"}}
	ciem := []asset.Edge{{SrcID: "r-1", SrcType: "iam_role", DstID: "r-2", DstType: "iam_role", EdgeType: "can_escalate_to"}}
	// sync runs one sweep of connector, gap after the one before it.
	sync := func(connector string, gap time.Duration, collected []asset.Asset, edges []asset.Edge) bool {
		store.Age("connector:"+connector, gap)
		store.Age("connector-ciem:"+connector, gap)
		stamped, err := assets.IngestStamped(connectorLoadSet(ctx, connector), restampLastSeen(collected, time.Now()), edges)
		require.NoError(t, err)
		require.NoError(t, assets.IngestEdges(ciemLoadSet(ctx, connector), ciem))
		return stamped
	}
	require.True(t, sync("c1", 0, collected, edges))
	first := loadSetVersion(t, marker)
	require.Equal(t, uint64(3), first, "inventory and CIEM edges are two sets")

	assert.False(t, sync("c1", 2*time.Hour, collected, edges), "identical rows two hours old are not written again")
	assert.False(t, sync("c1", 2*time.Hour, []asset.Asset{collected[1], collected[0]}, edges))
	assert.Equal(t, 1, writes)
	assert.True(t, sync("c1", 2*time.Hour, collected, edges), "six hours after the write they are")
	assert.Equal(t, 2, writes)
	assert.Equal(t, first, loadSetVersion(t, marker), "a restamp-only sync must not move the marker, written or not")

	changed := []asset.Asset{collected[0], {ID: "r-1", Type: "iam_role", Name: "role", RiskScore: 70}}
	assert.True(t, sync("c1", 2*time.Hour, changed, edges), "changed rows are written at any age")
	assert.Equal(t, first+1, loadSetVersion(t, marker), "a changed asset moves it; the unchanged CIEM set does not")

	assert.True(t, sync("c1", 2*time.Hour, changed, nil))
	assert.Equal(t, first+2, loadSetVersion(t, marker), "an edge the connector stopped reporting moves it")

	assert.True(t, sync("c2", 0, collected, edges))
	assert.Equal(t, first+4, loadSetVersion(t, marker), "another connector is compared with its own history")
}

// verify_ci_role writes one role row into a connector's inventory. A sync that
// collected the same role may have written its full row a moment earlier, and
// would then see its own rows as unchanged and leave the sparse one in place.
// Writing under the connector's key makes that next sync write in full.
func TestVerifiedRoleMakesTheConnectorsNextSyncWrite(t *testing.T) {
	var writes int
	marker := loadset.NewService(loadsettest.NewRepo())
	assets := asset.NewService(writeOnlyAssetRepo{assetWrites: &writes}).WithLoadSetMarker(marker)
	ctx := context.Background()
	const arn = "arn:aws:iam::1:role/deploy"
	collected := []asset.Asset{{ID: arn, Type: "iam_role", Name: "deploy", Metadata: map[string]string{"trust_policy": "{}"}}}
	sync := func() bool {
		stamped, err := assets.IngestStamped(connectorLoadSet(ctx, "c1"), restampLastSeen(collected, time.Now()), nil)
		require.NoError(t, err)
		return stamped
	}
	require.True(t, sync())
	require.False(t, sync(), "undisturbed, the identical sync is left out")

	sink := &markedSink{assets: assets}
	w := NewVerifyCIRoleWorker(&fakeLive{role: map[string]any{"arn": arn, "role_name": "deploy", "path": "/"}},
		stubConnectorByAccount{accountID: "1", connectorID: "c1"}, sink, sink)
	require.NoError(t, w.run(ctx, VerifyCIRoleArgs{RepoID: "org/repo", TargetARN: arn, AccountID: "1"}))
	before := loadSetVersion(t, marker)

	wrote := writes
	assert.True(t, sync(), "the connector's rows are no longer the last thing written under its key")
	assert.Equal(t, wrote+1, writes)
	assert.Equal(t, before+1, loadSetVersion(t, marker), "and the graph worker reloads the restored row")
}

// markedSink routes the verify job's writes through a marked asset service.
type markedSink struct {
	fakeSink
	assets *asset.Service
}

func (s *markedSink) Ingest(ctx context.Context, a []asset.Asset, e []asset.Edge) error {
	return s.assets.Ingest(ctx, a, e)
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
// submission) go through the plain calls and always move the marker.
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
