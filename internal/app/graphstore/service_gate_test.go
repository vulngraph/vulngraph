package graphstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/loadset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

type stubMarker struct {
	version uint64
	open    bool
	readAt  time.Time
	err     error
}

func (m *stubMarker) LoadSetState(context.Context) (uint64, bool, time.Time, error) {
	return m.version, m.open, m.readAt, m.err
}

// countingAssets counts whole-load-set reads: the cost the gate exists to avoid.
type countingAssets struct {
	a     []asset.Asset
	reads *int
}

func (s countingAssets) ListAll(context.Context, asset.SyncProjection) (asset.AssetSyncResult, error) {
	*s.reads++
	return asset.AssetSyncResult{Assets: correlatedFixture(s.a)}, nil
}

type gateFixture struct {
	svc    *Service
	marker *stubMarker
	assets []asset.Asset
	edges  []asset.Edge
	sigs   map[string]NodeSignals
	reads  int
}

func newGateFixture(t *testing.T) *gateFixture {
	t.Helper()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	t.Cleanup(svc.Close)
	f := &gateFixture{svc: svc, marker: &stubMarker{version: 7}}
	f.assets, f.edges, f.sigs = digestFixture()
	return f
}

// sync runs one gated sync and reports whether it read the load set.
func (f *gateFixture) sync(t *testing.T) bool {
	t.Helper()
	before := f.reads
	require.NoError(t, f.svc.SyncIfLoadSetChanged(context.Background(), f.marker,
		countingAssets{f.assets, &f.reads}, stubEdges{f.edges}, stubSignals{f.sigs}))
	return f.reads > before
}

func TestGate_FirstSyncReadsTheLoadSet(t *testing.T) {
	f := newGateFixture(t)
	assert.True(t, f.sync(t), "a process that has loaded nothing has nothing to compare the marker with")
	assert.Equal(t, syncPathFull, f.svc.LastSyncPath())
}

// SyncReadAt is the marker store's own clock at the read, never this
// process's, and a sync whose marker read failed leaves no reading.
func TestGate_SyncReadAtIsTheMarkerStoresClock(t *testing.T) {
	f := newGateFixture(t)
	dbClock := time.Now().Add(-time.Hour) // a database clock an hour behind this process
	f.marker.readAt = dbClock
	require.True(t, f.sync(t))
	assert.True(t, f.svc.SyncReadAt().Equal(dbClock))
	f.marker.err = errors.New("marker down")
	f.sync(t)
	assert.True(t, f.svc.SyncReadAt().IsZero(), "no marker read, no reading")
}

func TestGate_UnchangedMarkerSkipsTheReadAndStillRefreshesSignals(t *testing.T) {
	f := newGateFixture(t)
	require.True(t, f.sync(t))
	built := f.svc.LastBuiltAt()

	// A finding changed. Findings are not load-set content, so the marker did
	// not move; the cheap path must still serve the new signal.
	f.sigs = map[string]NodeSignals{
		"lb-1":  {HasKEV: true, Exploitable: true, MaxScore: 95, PrivescCount: 2},
		"pod-1": f.sigs["pod-1"],
	}
	assert.False(t, f.sync(t), "no writer moved the marker: the load set must not be read")
	assert.Equal(t, syncPathUnread, f.svc.LastSyncPath())
	res, err := f.svc.RunCypher(context.Background(), `MATCH (n:Asset {id: "lb-1"}) RETURN n`, 10, 10)
	require.NoError(t, err)
	require.Len(t, res.Nodes, 1)
	assert.Equal(t, 95, res.Nodes[0].MaxScore)
	assert.False(t, f.svc.LastBuiltAt().Before(built), "a graph proven current is fresh")

	assert.False(t, f.sync(t), "and it stays cheap sweep after sweep")
}

func TestGate_MovedMarkerReadsTheLoadSet(t *testing.T) {
	f := newGateFixture(t)
	require.True(t, f.sync(t))
	require.False(t, f.sync(t))

	// A writer changed an asset's risk score and bumped. The signal-only path
	// cannot refresh scores, so the read must happen and rewrite them.
	for i := range f.assets {
		if f.assets[i].ID == "lb-1" {
			f.assets[i].RiskScore = 99
		}
	}
	f.marker.version++
	assert.True(t, f.sync(t))
	assert.Equal(t, syncPathSignals, f.svc.LastSyncPath(), "the digest gate still picks the in-place score refresh")
	assert.GreaterOrEqual(t, nodeScore(t, f.svc, "Asset", "lb-1"), 99)

	// The version is remembered whichever path the load took, not only after a
	// full rebuild: otherwise every later sweep would read the load set again.
	assert.False(t, f.sync(t))
	f.marker.version++
	assert.True(t, f.sync(t))
	assert.Equal(t, syncPathNoop, f.svc.LastSyncPath(), "a bump with identical content costs one read")
	assert.False(t, f.sync(t))
}

// The reader's half of the crash-ordering argument. A write is in flight (or
// its writer died): the version has not moved, and a load taken now may hold
// only part of it. The worker must keep reading until the intent is gone, and
// read once more when the completed write bumps.
func TestGate_OpenWriteIntentForcesTheRead(t *testing.T) {
	f := newGateFixture(t)
	require.True(t, f.sync(t))

	f.marker.open = true
	assert.True(t, f.sync(t), "an open intent means the load set may be changing under an unchanged version")
	assert.True(t, f.sync(t), "and keeps meaning it for as long as it is open")

	f.marker.open = false
	f.marker.version++
	assert.True(t, f.sync(t), "the completed write bumped: the mid-write load is not trusted")
	assert.False(t, f.sync(t))
}

func TestGate_SafetyIntervalForcesTheRead(t *testing.T) {
	f := newGateFixture(t)
	require.True(t, f.sync(t))
	require.False(t, f.sync(t))

	// Rows age out of the load set with no writer and no bump.
	f.svc.lastLoadAt.Store(time.Now().Add(-LoadSetSafetyInterval + time.Minute).UnixNano())
	assert.False(t, f.sync(t))
	f.svc.lastLoadAt.Store(time.Now().Add(-LoadSetSafetyInterval).UnixNano())
	assert.True(t, f.sync(t), "the unconditional read is what notices aged-out rows")
	assert.False(t, f.sync(t), "and it restarts the interval")
}

func TestGate_UnreadableMarkerReadsTheLoadSet(t *testing.T) {
	f := newGateFixture(t)
	require.True(t, f.sync(t))
	f.marker.err = errors.New("postgres down")
	assert.True(t, f.sync(t), "unknown is not unchanged")
	f.marker.err = nil
	assert.False(t, f.sync(t), "the version read before the earlier load still predates this one")
}

// A failed signal write leaves the graph with a mix of old and new signals
// and drops the latched digest so the next sync rebuilds. The gate must not
// route that next sync back to the signal-only path.
func TestGate_FailedSignalRefreshForcesTheNextRead(t *testing.T) {
	f := newGateFixture(t)
	require.True(t, f.sync(t))
	err := f.svc.SyncIfLoadSetChanged(context.Background(), f.marker,
		countingAssets{f.assets, &f.reads}, stubEdges{f.edges}, failingSignals{})
	require.Error(t, err)
	assert.True(t, f.sync(t))
}

// The enrichment drift sweep skips its walk while this value holds still, so it
// must move for every change a signal reader can observe and for nothing else.
func TestSignalGenerationMovesOnlyWhenServedSignalsChange(t *testing.T) {
	f := newGateFixture(t)
	_, ok := f.svc.SignalGeneration()
	require.False(t, ok, "no graph is served yet")

	require.True(t, f.sync(t))
	built, ok := f.svc.SignalGeneration()
	require.True(t, ok)

	require.False(t, f.sync(t))
	same, ok := f.svc.SignalGeneration()
	require.True(t, ok)
	assert.Equal(t, built, same, "an unchanged sweep serves the same signals")

	f.sigs = map[string]NodeSignals{
		"lb-1":  {HasKEV: true, Exploitable: true, MaxScore: 95, PrivescCount: 2},
		"pod-1": f.sigs["pod-1"],
	}
	require.False(t, f.sync(t))
	refreshed, _ := f.svc.SignalGeneration()
	assert.Greater(t, refreshed, same, "an in-place signal refresh changes what readers are served")

	// A resource the graph does not hold: no row is written, but readers that
	// fall back to ClickHouse for it now see a different finding rollup.
	f.sigs["not-loaded"] = NodeSignals{PrivescCount: 1}
	require.False(t, f.sync(t))
	rollup, _ := f.svc.SignalGeneration()
	assert.Greater(t, rollup, refreshed)

	f.marker.version++
	f.assets = append(f.assets, asset.Asset{ID: "lb-2", Type: "load_balancer", Provider: "aws"})
	f.edges = append(f.edges, asset.Edge{SrcID: "lb-2", DstID: "pod-1", EdgeType: "routes_to"})
	require.True(t, f.sync(t))
	rebuilt, _ := f.svc.SignalGeneration()
	assert.Greater(t, rebuilt, rollup, "a rebuilt graph may serve different exposure and reach")
}

// A refresh too large to write under the read lock must not be written in
// place, and must not leave the old signals served: the graph is rebuilt.
func TestGate_OversizedSignalRefreshRebuildsInsteadOfWritingInPlace(t *testing.T) {
	f := newGateFixture(t)
	require.True(t, f.sync(t))
	f.svc.signalRowLimitOverride = 1

	f.sigs = map[string]NodeSignals{
		"lb-1":  {HasKEV: true, Exploitable: true, MaxScore: 95, PrivescCount: 2},
		"pod-1": {MaxScore: 41},
	}
	assert.True(t, f.sync(t), "two changed rows exceed the limit of one: the load set is read")
	assert.Equal(t, syncPathFull, f.svc.LastSyncPath())
	_, lock := f.svc.SignalRefreshStats()
	assert.Zero(t, lock, "the in-place write must not have taken the read lock")
	res, err := f.svc.RunCypher(context.Background(), `MATCH (n:Asset {id: "lb-1"}) RETURN n`, 10, 10)
	require.NoError(t, err)
	require.Len(t, res.Nodes, 1)
	assert.Equal(t, 95, res.Nodes[0].MaxScore)

	assert.False(t, f.sync(t), "the rebuild latched the new signals, so the next sweep is cheap again")
}

// The safety interval and the restamp window are only safe relative to the
// liveness windows they are derived from. If a window shrinks, these must be
// revisited rather than silently outliving it.
func TestLoadSetIntervalsSitInsideTheLivenessWindows(t *testing.T) {
	require.Contains(t, graphschema.EdgeFreshnessCond, "INTERVAL 48 HOUR")
	require.Contains(t, asset.EphemeralLivenessCond, "INTERVAL 72 HOUR")
	const shortest = 48 * time.Hour
	assert.LessOrEqual(t, LoadSetSafetyInterval, shortest/12,
		"an aged-out row may be served for the safety interval past its window")
	assert.LessOrEqual(t, loadset.RestampWindow, shortest/2,
		"a restamp claim must be made while every row of the previous write is still live")
}

// The load-set digest ignores the observation timestamp embedded in these
// metadata keys. That is only sound while the graph does not load them.
func TestObservationStampedMetadataIsNotLoaded(t *testing.T) {
	for _, key := range asset.ObservationStampedMetadataKeys {
		assert.NotContains(t, SyncMetadataKeys, key)
	}
}
