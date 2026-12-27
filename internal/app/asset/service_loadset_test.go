package asset

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/loadset"
	"github.com/vulngraph/vulngraph/internal/app/loadset/loadsettest"
)

// markedRepo is fakeRepo plus the derivation writes, with a switchable failure.
// Its active generation is the one with the highest source version, which is
// how the ClickHouse readers resolve it.
type markedRepo struct {
	*fakeRepo
	failWrites  error
	generations map[int64]string // source version (unix nanos) -> digest
	published   int
	// duringPublish runs inside PublishFindingRisk, before its commit.
	duringPublish func()
	annotations   int
	// edgeWrites counts the UpsertEdges calls that reached storage.
	edgeWrites int
	// marker is the load-set store behind the service, for ageing a key.
	marker *loadsettest.Repo
}

func (r *markedRepo) UpsertEdges(ctx context.Context, edges []Edge) error {
	if r.failWrites != nil {
		return r.failWrites
	}
	r.edgeWrites++
	return r.fakeRepo.UpsertEdges(ctx, edges)
}

func (r *markedRepo) BeginDerivedUpdate(context.Context) (time.Time, error) { return time.Now(), nil }

func (r *markedRepo) PublishFindingRisk(_ context.Context, version time.Time, scores map[string]uint8) error {
	if hook := r.duringPublish; hook != nil {
		r.duringPublish = nil
		hook()
	}
	if r.failWrites != nil {
		return r.failWrites
	}
	_, digest := findingRiskRows(scores)
	r.generations[version.UnixNano()] = digest
	r.published++
	return nil
}

func (r *markedRepo) WriteAnnotations(context.Context, time.Time, []Annotation) error {
	r.annotations++
	return nil
}

func (r *markedRepo) ActiveFindingRiskDigest(context.Context) (string, error) {
	var newest int64
	for v := range r.generations {
		newest = max(newest, v)
	}
	return r.generations[newest], nil
}

func newMarked(t *testing.T) (*Service, *markedRepo, *loadset.Service) {
	t.Helper()
	repo := &markedRepo{fakeRepo: newFakeRepo(), generations: map[int64]string{}, marker: loadsettest.NewRepo()}
	marker := loadset.NewService(repo.marker)
	return NewService(repo).WithLoadSetMarker(marker), repo, marker
}

func markerState(t *testing.T, m *loadset.Service) loadset.State {
	t.Helper()
	st, err := m.State(context.Background())
	require.NoError(t, err)
	return st
}

func observed(id, name string, at time.Time) Asset {
	return Asset{ID: id, Name: name, Type: "ec2_instance", Tags: map[string]string{"env": "prod", "team": "a"},
		Metadata: map[string]string{"public": "true"}, DiscoveredAt: at, LastSeen: at}
}

func edge(src, dst, kind string, props map[string]string) Edge {
	return Edge{SrcID: src, SrcType: "t", DstID: dst, DstType: "t", EdgeType: kind, Properties: props}
}

func TestLoadSetDigestIsOrderIndependentAndContentSensitive(t *testing.T) {
	now := time.Now()
	assets := []Asset{observed("a", "a", now), observed("b", "b", now)}
	edges := []Edge{
		edge("a", "b", "runs_in", map[string]string{"k1": "v1", "k2": "v2"}),
		edge("b", "a", "can_access", nil),
	}
	digest := func(assets []Asset, edges []Edge) []byte {
		var d loadSetDigest
		d.add(assets, edges)
		return d.sum()
	}
	base := digest(assets, edges)

	later := now.Add(time.Hour)
	reordered := digest(
		[]Asset{observed("b", "b", later), observed("a", "a", later)},
		[]Edge{edges[1], edge("a", "b", "runs_in", map[string]string{"k2": "v2", "k1": "v1"})})
	assert.Equal(t, base, reordered, "row order, map order and liveness stamps must not move the digest")

	changed := map[string][]byte{
		"edge property value": digest(assets, []Edge{edge("a", "b", "runs_in", map[string]string{"k1": "v1", "k2": "CHANGED"}), edges[1]}),
		"edge removed":        digest(assets, edges[:1]),
		"edge duplicated":     digest(assets, append([]Edge{edges[0]}, edges...)),
		"edge type":           digest(assets, []Edge{edge("a", "b", "deploys_to", edges[0].Properties), edges[1]}),
		"edge direction":      digest(assets, []Edge{edges[0], edge("a", "b", "can_access", nil)}),
		"asset name":          digest([]Asset{observed("a", "renamed", now), assets[1]}, edges),
		"asset removed":       digest(assets[:1], edges),
		"property moved between edges": digest(assets, []Edge{
			edge("a", "b", "runs_in", map[string]string{"k1": "v1"}),
			edge("b", "a", "can_access", map[string]string{"k2": "v2"})}),
	}
	for name, got := range changed {
		assert.NotEqual(t, base, got, name)
	}
}

func TestIngestUnderLoadSetKeyBumpsOnlyOnChangedContent(t *testing.T) {
	svc, repo, marker := newMarked(t)
	ctx := WithLoadSet(context.Background(), "connector:c1")
	now := time.Now()
	assets := []Asset{observed("a", "a", now), observed("b", "b", now)}
	edges := []Edge{edge("a", "b", "runs_in", map[string]string{"via": "x"})}

	require.NoError(t, svc.Ingest(ctx, assets, edges))
	first := markerState(t, marker)
	assert.Equal(t, uint64(2), first.Version, "the first write of a set is a change")

	// The restamp a no-change sync performs: same rows, new observation times.
	// Written again once the stored rows are old enough, and never a bump.
	later := now.Add(2 * time.Hour)
	restamp := []Asset{observed("b", "b", later), observed("a", "a", later)}
	repo.marker.Age("connector:c1", RestampWriteInterval)
	require.NoError(t, svc.Ingest(ctx, restamp, edges))
	assert.Equal(t, first, markerState(t, marker), "a restamp-only write must not bump")
	assert.Equal(t, later, repo.assets["a"].LastSeen, "and still refreshes the liveness stamps")

	require.NoError(t, svc.Ingest(ctx, restamp, []Edge{edge("a", "b", "runs_in", map[string]string{"via": "y"})}))
	assert.Equal(t, first.Version+1, markerState(t, marker).Version, "a changed edge property bumps")

	require.NoError(t, svc.Ingest(ctx, restamp[:1], nil))
	assert.Equal(t, first.Version+2, markerState(t, marker).Version, "rows the source stopped reporting bump")

	// A second key is compared against its own history only.
	other := WithLoadSet(context.Background(), "connector:c2")
	require.NoError(t, svc.IngestEdges(other, edges))
	require.NoError(t, svc.IngestEdges(other, edges))
	assert.Equal(t, first.Version+3, markerState(t, marker).Version)
}

func TestUnkeyedWritesAlwaysBump(t *testing.T) {
	svc, _, marker := newMarked(t)
	ctx := context.Background()
	edges := []Edge{edge("a", "b", "runs_package", nil)}
	writes := map[string]func() error{
		"Ingest":           func() error { return svc.Ingest(ctx, []Asset{observed("a", "a", time.Now())}, edges) },
		"IngestEdges":      func() error { return svc.IngestEdges(ctx, edges) },
		"IngestAssets":     func() error { return svc.IngestAssets(ctx, []Asset{observed("a", "a", time.Now())}) },
		"WriteAnnotations": func() error { return svc.WriteAnnotations(ctx, time.Now(), []Annotation{{ID: "a"}}) },
	}
	for name, write := range writes {
		before := markerState(t, marker)
		require.NoError(t, write(), name)
		require.NoError(t, write(), name)
		after := markerState(t, marker)
		assert.Equal(t, before.Version+2, after.Version, "%s: identical unkeyed writes still bump", name)
		assert.False(t, after.WritesOpen, name)
	}
}

func TestFailedKeyedWriteBumpsAndForgetsTheDigest(t *testing.T) {
	svc, repo, marker := newMarked(t)
	ctx := WithLoadSet(context.Background(), "connector:c1")
	edges := []Edge{edge("a", "b", "runs_in", nil)}
	require.NoError(t, svc.IngestEdges(ctx, edges))
	before := markerState(t, marker)

	repo.failWrites = errors.New("clickhouse down")
	changed := []Edge{edge("a", "c", "runs_in", nil)}
	require.ErrorIs(t, svc.IngestEdges(ctx, changed), repo.failWrites)
	failed := markerState(t, marker)
	assert.Equal(t, before.Version+1, failed.Version, "a prefix of the rows may be visible")
	assert.False(t, failed.WritesOpen)

	repo.failWrites = nil
	wrote := repo.edgeWrites
	require.NoError(t, svc.IngestEdges(ctx, edges))
	assert.Equal(t, failed.Version+1, markerState(t, marker).Version,
		"the pre-failure digest must not be trusted: the failed write may have landed rows")
	assert.Equal(t, wrote+1, repo.edgeWrites, "so the set written before the failure is written again, however recent")
}

func TestDeletesForgetDigestsSoARecreatedRowBumps(t *testing.T) {
	svc, repo, marker := newMarked(t)
	keyed := WithLoadSet(context.Background(), "connector:c1")
	edges := []Edge{edge("a", "b", "runs_in", nil)}
	require.NoError(t, svc.IngestEdges(keyed, edges))

	before := markerState(t, marker)
	_, err := svc.RetireAssets(context.Background(), map[string]time.Time{"a": time.Now()})
	require.NoError(t, err)
	retired := markerState(t, marker)
	assert.Equal(t, before.Version+1, retired.Version)
	assert.False(t, retired.WritesOpen, "retirement deletes synchronously")

	wrote := repo.edgeWrites
	require.NoError(t, svc.IngestEdges(keyed, edges))
	assert.Equal(t, retired.Version+1, markerState(t, marker).Version,
		"the same edges after a delete re-create rows: not a restamp")
	assert.Equal(t, wrote+1, repo.edgeWrites, "and they are written, however recently the key last wrote")

	// The purge mutation is asynchronous, so its intent stays open.
	_, err = svc.PurgeEdgesForAssets(context.Background(), []string{"a"})
	require.NoError(t, err)
	purged := markerState(t, marker)
	assert.True(t, purged.WritesOpen, "the worker must keep loading until the mutation has certainly applied")
	_, err = svc.PurgeAccount(context.Background(), "aws", "1")
	require.NoError(t, err)
	assert.Greater(t, markerState(t, marker).Version, purged.Version)
}

// The point of the marker's write time: an identical set is not written again
// while the stored rows are young, and is written as soon as they are not.
func TestIdenticalKeyedWriteIsLeftOutUntilTheIntervalHasPassed(t *testing.T) {
	svc, repo, marker := newMarked(t)
	const key = "connector:c1"
	ctx := WithLoadSet(context.Background(), key)
	first := time.Now().Add(-RestampWriteInterval)
	edges := []Edge{edge("a", "b", "runs_in", nil)}
	sweep := func(at time.Time) bool {
		t.Helper()
		stamped, err := svc.IngestStamped(ctx, []Asset{observed("a", "a", at), observed("b", "b", at)}, edges)
		require.NoError(t, err)
		return stamped
	}

	require.True(t, sweep(first), "the first write of a set is made")
	version := markerState(t, marker).Version
	require.Equal(t, 1, repo.edgeWrites)

	repo.marker.Age(key, RestampWriteInterval-time.Minute)
	assert.False(t, sweep(first.Add(time.Hour)), "an identical set written under the interval ago is left out")
	assert.Equal(t, 1, repo.edgeWrites)
	assert.Equal(t, first, repo.assets["a"].LastSeen, "the stored rows keep the stamps of the write that made them")

	repo.marker.Age(key, time.Minute)
	last := first.Add(2 * time.Hour)
	assert.True(t, sweep(last), "at the interval the set is written again")
	assert.Equal(t, 2, repo.edgeWrites)
	assert.Equal(t, last, repo.assets["a"].LastSeen)

	assert.False(t, sweep(last.Add(time.Hour)), "and that write starts the interval over")
	assert.Equal(t, 2, repo.edgeWrites)
	after := markerState(t, marker)
	assert.Equal(t, version, after.Version, "none of it is a content change")
	assert.False(t, after.WritesOpen)
}

// Everything that makes the stored rows something other than the last complete
// write of the key forces the next identical write to be made, at any age.
func TestLeftOutWriteIsForcedWheneverTheStoredRowsAreNotProven(t *testing.T) {
	const key = "connector:c1"
	edges := []Edge{edge("a", "b", "runs_in", nil)}
	changed := []Edge{edge("a", "c", "runs_in", nil)}
	cases := map[string]func(t *testing.T, svc *Service, repo *markedRepo, marker *loadset.Service){
		"a run of the key that died mid-write": func(t *testing.T, _ *Service, _ *markedRepo, marker *loadset.Service) {
			_, err := marker.Begin(context.Background(), key, []byte("other rows"), 0)
			require.NoError(t, err)
		},
		"a write that failed part-way": func(t *testing.T, svc *Service, repo *markedRepo, _ *loadset.Service) {
			repo.failWrites = errors.New("clickhouse down")
			require.Error(t, svc.IngestEdges(WithLoadSet(context.Background(), key), changed))
			repo.failWrites = nil
		},
		"a restamp write that failed": func(t *testing.T, svc *Service, repo *markedRepo, _ *loadset.Service) {
			repo.marker.Age(key, RestampWriteInterval)
			repo.failWrites = errors.New("clickhouse down")
			require.Error(t, svc.IngestEdges(WithLoadSet(context.Background(), key), edges))
			repo.failWrites = nil
		},
		"another run of the key overlapping": func(t *testing.T, svc *Service, _ *markedRepo, marker *loadset.Service) {
			other, err := marker.Begin(context.Background(), key, []byte("other rows"), 0)
			require.NoError(t, err)
			require.NoError(t, svc.IngestEdges(WithLoadSet(context.Background(), key), edges))
			require.NoError(t, marker.End(context.Background(), other, []byte("other rows")))
		},
		"a delete": func(t *testing.T, svc *Service, _ *markedRepo, _ *loadset.Service) {
			_, err := svc.RetireAssets(context.Background(), map[string]time.Time{"a": time.Now()})
			require.NoError(t, err)
		},
		"an asynchronous purge": func(t *testing.T, svc *Service, _ *markedRepo, _ *loadset.Service) {
			_, err := svc.PurgeEdgesForAssets(context.Background(), []string{"zz"})
			require.NoError(t, err)
		},
		"changed content in between": func(t *testing.T, svc *Service, _ *markedRepo, _ *loadset.Service) {
			require.NoError(t, svc.IngestEdges(WithLoadSet(context.Background(), key), changed))
		},
		"a subset of the set in between": func(t *testing.T, svc *Service, _ *markedRepo, _ *loadset.Service) {
			require.NoError(t, svc.IngestEdges(WithLoadSet(context.Background(), key), nil))
		},
	}
	for name, disturb := range cases {
		t.Run(name, func(t *testing.T) {
			svc, repo, marker := newMarked(t)
			ctx := WithLoadSet(context.Background(), key)
			require.NoError(t, svc.IngestEdges(ctx, edges))
			require.NoError(t, svc.IngestEdges(ctx, edges))
			require.Equal(t, 1, repo.edgeWrites, "undisturbed, the second identical write is left out")

			disturb(t, svc, repo, marker)
			wrote := repo.edgeWrites
			require.NoError(t, svc.IngestEdges(ctx, edges))
			assert.Equal(t, wrote+1, repo.edgeWrites, "the set must be written again")
		})
	}
}

// A write that is left out reports it, and a failed one is not "stamped".
func TestIngestStampedReportsWhetherTheRowsWereWritten(t *testing.T) {
	svc, repo, _ := newMarked(t)
	ctx := WithLoadSet(context.Background(), "connector:c1")
	assets := []Asset{observed("a", "a", time.Now())}
	edges := []Edge{edge("a", "b", "runs_in", nil)}

	stamped, err := svc.IngestStamped(ctx, assets, edges)
	require.NoError(t, err)
	assert.True(t, stamped)
	stamped, err = svc.IngestStamped(ctx, assets, edges)
	require.NoError(t, err)
	assert.False(t, stamped, "left out")

	repo.failWrites = errors.New("clickhouse down")
	stamped, err = svc.IngestStamped(ctx, assets, []Edge{edge("a", "c", "runs_in", nil)})
	require.Error(t, err)
	assert.False(t, stamped, "failed")
	repo.failWrites = nil

	stamped, err = svc.IngestStamped(context.Background(), assets, edges)
	require.NoError(t, err)
	assert.True(t, stamped, "a write with no key is always made")

	plain := NewService(newFakeRepo())
	stamped, err = plain.IngestStamped(ctx, assets, edges)
	require.NoError(t, err)
	assert.True(t, stamped, "and so is every write of a service with no marker")
}

func TestLoadSetStreamComparesTheWholeSweep(t *testing.T) {
	svc, repo, marker := newMarked(t)
	page1 := []Edge{edge("a", "b", "can_access", map[string]string{"confidence": "high"})}
	page2 := []Edge{edge("b", "c", "can_access", nil)}
	notes := []Annotation{{ID: "w", Source: ManifestDriftSource, InputKey: "k", Metadata: map[string]string{"drift": "x"}}}

	sweep := func(complete bool, pages ...[]Edge) loadset.State {
		ctx, stream, err := svc.OpenLoadSetStream(context.Background(), "correlate")
		require.NoError(t, err)
		assert.True(t, markerState(t, marker).WritesOpen, "the sweep's intent precedes its first page")
		for _, p := range pages {
			require.NoError(t, svc.IngestEdges(ctx, p))
		}
		require.NoError(t, svc.WriteAnnotations(ctx, time.Now(), notes))
		require.NoError(t, stream.Close(ctx, complete))
		st := markerState(t, marker)
		assert.False(t, st.WritesOpen)
		return st
	}
	first := sweep(true, page1, page2)
	assert.Equal(t, uint64(2), first.Version)
	assert.Equal(t, first, sweep(true, page2, page1), "the same edges in other pages: no bump")
	assert.Equal(t, 2, repo.annotations)

	changed := sweep(true, page1)
	assert.Equal(t, first.Version+1, changed.Version, "an edge the sweep stopped deriving bumps")

	partial := sweep(false, page1)
	assert.Equal(t, changed.Version+1, partial.Version, "a partial or failed sweep always bumps")
	assert.Equal(t, partial.Version+1, sweep(true, page1).Version,
		"and the next full sweep cannot claim a restamp against it")
}

// The overlap hazard. Readers resolve to the generation with the highest
// source version, and a skipped publication writes none. With a skip that only
// compares digests, an older run finishing after a newer run's skip commits its
// older scores and becomes active.
func TestPublishFindingRisk_OlderRunCannotBecomeActiveAfterANewerSkip(t *testing.T) {
	svc, repo, marker := newMarked(t)
	ctx := context.Background()
	base := time.Now().Add(-time.Minute)
	current := map[string]uint8{"a": 90}
	stale := map[string]uint8{"a": 10}
	_, currentDigest := findingRiskRows(current)

	require.NoError(t, svc.PublishFindingRisk(ctx, base, current))
	require.Equal(t, 1, repo.published)
	version := markerState(t, marker).Version

	// The newer sweep computes the same scores: nothing is rewritten.
	require.NoError(t, svc.PublishFindingRisk(ctx, base.Add(30*time.Second), current))
	assert.Equal(t, 1, repo.published, "an identical generation must not be rewritten")
	assert.Equal(t, version, markerState(t, marker).Version)

	// An overlapping sweep that read findings earlier publishes last.
	require.NoError(t, svc.PublishFindingRisk(ctx, base.Add(20*time.Second), stale))
	active, err := repo.ActiveFindingRiskDigest(ctx)
	require.NoError(t, err)
	assert.Equal(t, currentDigest, active, "an older run must not replace scores a newer run confirmed")
	assert.Equal(t, 1, repo.published)
}

// The other interleaving: the older run is still publishing when the newer one
// arrives. The newer one must then write its generation, so that it — not the
// older run's commit — is the highest.
func TestPublishFindingRisk_NewerRunPublishesWhileOlderIsInFlight(t *testing.T) {
	svc, repo, marker := newMarked(t)
	ctx := context.Background()
	base := time.Now().Add(-time.Minute)
	current := map[string]uint8{"a": 90}
	stale := map[string]uint8{"a": 10}
	_, currentDigest := findingRiskRows(current)
	require.NoError(t, svc.PublishFindingRisk(ctx, base, current))

	repo.duringPublish = func() {
		require.NoError(t, svc.PublishFindingRisk(ctx, base.Add(30*time.Second), current))
	}
	require.NoError(t, svc.PublishFindingRisk(ctx, base.Add(20*time.Second), stale))

	assert.Equal(t, 3, repo.published, "the newer run may not skip while an older one can still commit")
	active, err := repo.ActiveFindingRiskDigest(ctx)
	require.NoError(t, err)
	assert.Equal(t, currentDigest, active)
	assert.False(t, markerState(t, marker).WritesOpen)

	// Neither overlapping run's digest is trusted: the next one publishes.
	require.NoError(t, svc.PublishFindingRisk(ctx, base.Add(40*time.Second), current))
	assert.Equal(t, 4, repo.published)
	require.NoError(t, svc.PublishFindingRisk(ctx, base.Add(50*time.Second), current))
	assert.Equal(t, 4, repo.published)
}

func TestPublishFindingRisk_ChangedScoresPublishAndBump(t *testing.T) {
	svc, repo, marker := newMarked(t)
	ctx := context.Background()
	base := time.Now().Add(-time.Minute)
	require.NoError(t, svc.PublishFindingRisk(ctx, base, map[string]uint8{"a": 90}))
	before := markerState(t, marker)

	require.NoError(t, svc.PublishFindingRisk(ctx, base.Add(time.Second), map[string]uint8{"a": 40}))
	assert.Equal(t, 2, repo.published)
	assert.Equal(t, before.Version+1, markerState(t, marker).Version,
		"a new generation moves asset scores, so the worker must reload them")

	repo.failWrites = errors.New("clickhouse down")
	require.Error(t, svc.PublishFindingRisk(ctx, base.Add(2*time.Second), map[string]uint8{"a": 50}))
	repo.failWrites = nil
	require.NoError(t, svc.PublishFindingRisk(ctx, base.Add(3*time.Second), map[string]uint8{"a": 40}))
	assert.Equal(t, 3, repo.published, "after a failed publication the stored digest is unknown")
}

// The marker and ClickHouse can disagree (restore, lost table). The skip must
// follow ClickHouse.
func TestPublishFindingRisk_SkipRequiresClickHouseToAgree(t *testing.T) {
	svc, repo, _ := newMarked(t)
	ctx := context.Background()
	base := time.Now().Add(-time.Minute)
	scores := map[string]uint8{"a": 90}
	require.NoError(t, svc.PublishFindingRisk(ctx, base, scores))

	clear(repo.generations)
	require.NoError(t, svc.PublishFindingRisk(ctx, base.Add(time.Second), scores))
	assert.Equal(t, 2, repo.published)
	_, want := findingRiskRows(scores)
	active, err := repo.ActiveFindingRiskDigest(ctx)
	require.NoError(t, err)
	assert.Equal(t, want, active)
}

func TestServiceWithoutMarkerWritesUnchanged(t *testing.T) {
	repo := &markedRepo{fakeRepo: newFakeRepo(), generations: map[int64]string{}}
	svc := NewService(repo)
	ctx, stream, err := svc.OpenLoadSetStream(context.Background(), "correlate")
	require.NoError(t, err)
	require.NoError(t, svc.IngestEdges(ctx, []Edge{edge("a", "b", "runs_in", nil)}))
	require.NoError(t, stream.Close(ctx, true))
	scores := map[string]uint8{"a": 1}
	require.NoError(t, svc.PublishFindingRisk(ctx, time.Now(), scores))
	require.NoError(t, svc.PublishFindingRisk(ctx, time.Now(), scores))
	assert.Equal(t, 2, repo.published)
}

// A sync that returns the same assets with a value moved from one map to the
// other has changed them. It must be written, not left out as a restamp of an
// identical set: left out, the stored row keeps the old placement.
func TestChangedAssetIsWrittenEvenWhenOnlyAValueMovedBetweenMaps(t *testing.T) {
	svc, repo, _ := newMarked(t)
	ctx := WithLoadSet(context.Background(), "connector:c1")
	before := observed("role-1", "role-1", time.Now())
	before.Metadata = map[string]string{"role": "admin"}
	stamped, err := svc.IngestStamped(ctx, []Asset{before}, nil)
	require.NoError(t, err)
	require.True(t, stamped)

	after := observed("role-1", "role-1", time.Now())
	after.Tags = map[string]string{"role": "admin"}
	stamped, err = svc.IngestStamped(ctx, []Asset{after}, nil)
	require.NoError(t, err)
	require.True(t, stamped, "the set changed, so it is not a restamp")
	stored := repo.assets["role-1"]
	assert.Equal(t, "admin", stored.Tags["role"])
	assert.NotContains(t, stored.Metadata, "role")
}

// The marker lives in Postgres. If ClickHouse lost the rows (a restore from an
// older backup, a dropped table) the digest still matches, and without a look
// at ClickHouse the rows would not be written back until the interval passed.
func TestLeftOutWriteNeedsTheRowsToStillBeStored(t *testing.T) {
	assets := []Asset{observed("a", "a", time.Now()), observed("b", "b", time.Now())}
	for name, lose := range map[string]func(*markedRepo){
		"the rows are gone":            func(r *markedRepo) { delete(r.assets, "a"); delete(r.writtenAt, "a") },
		"the rows are an older backup": func(r *markedRepo) { r.writtenAt["a"] = time.Now().Add(-24 * time.Hour) },
		"the store cannot be asked":    func(r *markedRepo) { r.probeErr = errors.New("clickhouse down") },
	} {
		t.Run(name, func(t *testing.T) {
			svc, repo, marker := newMarked(t)
			ctx := WithLoadSet(context.Background(), "connector:c1")
			stamped, err := svc.IngestStamped(ctx, assets, nil)
			require.NoError(t, err)
			require.True(t, stamped)
			stamped, err = svc.IngestStamped(ctx, assets, nil)
			require.NoError(t, err)
			require.False(t, stamped, "with the rows stored, the identical set is left out")
			version := markerState(t, marker).Version

			lose(repo)
			stamped, err = svc.IngestStamped(ctx, assets, nil)
			require.NoError(t, err)
			assert.True(t, stamped, "the rows are written back")
			assert.Contains(t, repo.assets, "a")
			assert.Equal(t, version, markerState(t, marker).Version, "it is still the same content")
		})
	}
}

// endFailingMarker is a marker whose End fails, after the write it closes
// reached storage.
type endFailingMarker struct {
	LoadSetMarker
	err error
}

func (m endFailingMarker) End(context.Context, loadset.Write, []byte) error { return m.err }

// A write that landed but whose marker could not be completed is an error the
// sync records as a failure, never a clean write: the marker still holds the
// run open, and the graph worker would otherwise trust a load set it was
// never told changed.
func TestLandedWriteWithAFailedMarkerIsNotClean(t *testing.T) {
	_, repo, marker := newMarked(t)
	endErr := errors.New("postgres: begin: context deadline exceeded")
	svc := NewService(repo).WithLoadSetMarker(endFailingMarker{LoadSetMarker: marker, err: endErr})
	ctx := WithLoadSet(context.Background(), "connector:c1")
	stamped, err := svc.IngestStamped(ctx, []Asset{observed("a", "a", time.Now())}, nil)
	require.ErrorIs(t, err, endErr)
	assert.True(t, stamped, "the rows did reach storage")
	assert.Contains(t, repo.assets, "a")
	assert.True(t, markerState(t, marker).WritesOpen, "the run stays open on the marker")
}
