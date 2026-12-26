package overview

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
)

var t0 = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

type fakeFindings struct {
	sum   finding.Summary
	err   error
	calls atomic.Int32
	boom  bool
}

func (f *fakeFindings) Summary(context.Context, finding.Filter) (finding.Summary, error) {
	f.calls.Add(1)
	if f.boom {
		panic("findings exploded")
	}
	return f.sum, f.err
}

type fakeGraph struct {
	health explore.GraphHealth
	err    error
}

func (f fakeGraph) NodeCounts(context.Context) (int64, int64, int64, error) {
	return 700, 20, 10, f.err
}

func (f fakeGraph) GraphHealth(context.Context) (explore.GraphHealth, error) {
	return f.health, nil
}

type fakeConnectors struct {
	list []connector.Connector
	err  error
}

func (f fakeConnectors) List(_ context.Context, enabledOnly bool) ([]connector.Connector, error) {
	return f.list, f.err
}

type fakeDrift struct {
	events    []asset.DriftEvent
	truncated bool
	err       error
	byKind    map[asset.DriftKind]asset.DriftRead
	kindErr   error
}

func (f fakeDrift) Recent(context.Context, time.Duration, int) (asset.DriftRead, error) {
	return asset.DriftRead{Events: f.events, Truncated: f.truncated}, f.err
}

// RecentKind answers a kind's own read from byKind when set (a capped feed
// whose other kinds the feed left out), else from the feed's events of that
// kind, cut when the feed was.
func (f fakeDrift) RecentKind(_ context.Context, _ time.Duration, _ int, kind asset.DriftKind) (asset.DriftRead, error) {
	if f.err != nil {
		return asset.DriftRead{}, f.err
	}
	if r, ok := f.byKind[kind]; ok {
		return r, f.kindErr
	}
	var out []asset.DriftEvent
	for _, e := range f.events {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return asset.DriftRead{Events: out, Truncated: f.truncated && len(out) > 0}, f.kindErr
}

type fakeSuppressions struct {
	list []suppress.Suppression
	err  error
	now  time.Time
}

func (f fakeSuppressions) List(context.Context) ([]suppress.Suppression, error) { return f.list, f.err }
func (f fakeSuppressions) ExpiredNow(s suppress.Suppression) bool               { return s.Expired(f.now) }

func goodSources() (Sources, *fakeFindings) {
	ff := &fakeFindings{sum: finding.Summary{
		Total:         12,
		BySeverity:    map[finding.Severity]int{"critical": 2, "high": 10},
		ByBand:        map[string]int{"urgent": 3},
		ByOwner:       map[string]int{"payments": 7, "": 4, "platform": 1},
		ByEnvironment: map[string]int{"prod": 9, "dev": 3},
	}}
	done := t0.Add(-3 * time.Hour)
	older := t0.Add(-30 * time.Hour)
	return Sources{
		Findings: ff,
		Graph:    fakeGraph{health: explore.GraphHealth{Ready: true, NodeCount: 730, LastBuiltAt: t0.Add(-time.Hour)}},
		Connectors: fakeConnectors{list: []connector.Connector{
			{Type: "aws", Enabled: true, SyncStatus: connector.SyncOK, LastSuccessAt: &done},
			{Type: "aws", Enabled: true, SyncStatus: connector.SyncError, LastSuccessAt: &older},
			{Type: "github", Enabled: true, SyncStatus: connector.SyncPending},
			{Type: "github", Enabled: false, SyncStatus: connector.SyncOK},
			{Type: "gcp", Enabled: true, SyncStatus: connector.SyncOK, LastSuccessAt: &done, PartialStreak: connector.DefaultPartialStreakThreshold},
			{Type: "gcp", Enabled: true, SyncStatus: connector.SyncOK, LastSuccessAt: &done, SyncError: "AccessDenied"},
			{Type: "gcp", Enabled: true, SyncStatus: connector.SyncOK, LastSuccessAt: &older},
		}},
		Drift: fakeDrift{events: []asset.DriftEvent{
			{Kind: asset.DriftKindNewAsset, AssetID: "i-0001", AssetName: "vm-1", AssetType: "ec2_instance", DetectedAt: t0.Add(-time.Hour)},
			{Kind: asset.DriftKindNewExposure, AssetID: "arn:lb/1", AssetName: "lb-1", AssetType: "load_balancer", DetectedAt: t0.Add(-2 * time.Hour)},
		}},
		Suppressions: fakeSuppressions{now: t0, list: []suppress.Suppression{
			{ExpiresAt: t0.Add(24 * time.Hour)},
			{ExpiresAt: t0.Add(60 * 24 * time.Hour)},
			{ExpiresAt: t0.Add(-time.Hour)},
		}},
	}, ff
}

func newTestService(src Sources, now *time.Time) *Service {
	s := NewService(src)
	s.now = func() time.Time { return *now }
	return s
}

func TestGet_AssemblesEverySection(t *testing.T) {
	src, _ := goodSources()
	now := t0
	ov, err := newTestService(src, &now).Get(context.Background())
	require.NoError(t, err)

	require.Equal(t, t0, ov.GeneratedAt)
	require.True(t, ov.Findings.Known)
	require.Equal(t, 12, ov.Findings.Open)
	require.Equal(t, map[string]int{"critical": 2, "high": 10}, ov.Findings.BySeverity)
	require.Equal(t, []NameCount{{"payments", 7}, {"unresolved", 4}, {"platform", 1}}, ov.Findings.TopOwners)
	require.Equal(t, []NameCount{{"prod", 9}, {"dev", 3}}, ov.Findings.TopEnvironments)

	require.True(t, ov.Graph.Known)
	require.True(t, ov.Graph.Ready)
	require.EqualValues(t, 700, ov.Graph.Assets)
	require.NotNil(t, ov.Graph.LastBuiltAt)

	c := ov.Connectors
	require.Equal(t, ConnectorsSection{
		Known: true, Total: 7, Enabled: 6, ByType: map[string]int{"aws": 2, "github": 2, "gcp": 3},
		// A partial or stale sync keeps sync_status ok but is not synced.
		SyncOK: 1, Partial: 2, Stale: 1, Pending: 1, Errored: 1, NeverSucceeded: 1, OldestSuccessAt: c.OldestSuccessAt,
	}, c)
	require.Equal(t, c.Enabled, c.SyncOK+c.Partial+c.Stale+c.Pending+c.Errored, "every enabled connector is in one bucket")
	require.Equal(t, t0.Add(-30*time.Hour), *c.OldestSuccessAt)

	require.True(t, ov.Changes.Known)
	require.Equal(t, map[string]int{"new_asset": 1, "new_exposure": 1}, ov.Changes.ByKind)
	require.Equal(t, "new_exposure", ov.Changes.Events[0].Kind, "new exposures come first")
	require.Equal(t, SuppressionsSection{Known: true, Active: 2, ExpiringSoon: 1, Expired: 1}, ov.Suppressions)
}

// Each section can fail alone: it reads as not known, its values stay zero,
// the other sections are intact, and the text says "not measured" for it.
func TestGet_EachSectionFailsIndependently(t *testing.T) {
	boom := errors.New("store down")
	cases := []struct {
		name   string
		break_ func(*Sources)
		known  func(Overview) bool
		line   string
		absent []string
	}{
		{"findings", func(s *Sources) { s.Findings = &fakeFindings{err: boom} }, func(o Overview) bool { return o.Findings.Known }, "findings: not measured", []string{"open", "payments"}},
		{"graph", func(s *Sources) { s.Graph = fakeGraph{err: boom} }, func(o Overview) bool { return o.Graph.Known }, "graph: not measured", []string{"700"}},
		{"connectors", func(s *Sources) { s.Connectors = fakeConnectors{err: boom} }, func(o Overview) bool { return o.Connectors.Known }, "connectors: not measured", []string{"enabled"}},
		{"changes", func(s *Sources) { s.Drift = fakeDrift{err: boom} }, func(o Overview) bool { return o.Changes.Known }, "changes (24h): not measured", []string{"lb-1"}},
		{"suppressions", func(s *Sources) { s.Suppressions = fakeSuppressions{err: boom} }, func(o Overview) bool { return o.Suppressions.Known }, "suppressions: not measured", []string{"active"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src, _ := goodSources()
			tc.break_(&src)
			now := t0
			ov, err := newTestService(src, &now).Get(context.Background())
			require.NoError(t, err)
			require.False(t, tc.known(ov))

			text := ov.Text()
			require.Contains(t, text, tc.line)
			for _, line := range strings.Split(text, "\n") {
				if strings.HasPrefix(line, tc.line) {
					for _, bad := range tc.absent {
						require.NotContains(t, line, bad)
					}
				}
			}
			known := 0
			for _, k := range []bool{ov.Findings.Known, ov.Graph.Known, ov.Connectors.Known, ov.Changes.Known, ov.Suppressions.Known} {
				if k {
					known++
				}
			}
			require.Equal(t, 4, known, "the other sections are intact")
		})
	}
}

func TestGet_UnwiredSectionIsNotMeasured(t *testing.T) {
	src, _ := goodSources()
	src.Graph, src.Drift = nil, nil
	now := t0
	ov, err := newTestService(src, &now).Get(context.Background())
	require.NoError(t, err)
	require.False(t, ov.Graph.Known)
	require.False(t, ov.Changes.Known)
	require.Contains(t, ov.Text(), "graph: not measured")
	require.True(t, ov.Findings.Known)
}

func TestGet_NothingMeasuredIsUnavailable(t *testing.T) {
	now := t0
	_, err := newTestService(Sources{}, &now).Get(context.Background())
	require.ErrorIs(t, err, ErrUnavailable)

	_, err = newTestService(Sources{Findings: &fakeFindings{err: errors.New("down")}}, &now).Get(context.Background())
	require.ErrorIs(t, err, ErrUnavailable)
}

func TestGet_APanickingSourceDoesNotCrash(t *testing.T) {
	src, _ := goodSources()
	src.Findings = &fakeFindings{boom: true}
	now := t0
	ov, err := newTestService(src, &now).Get(context.Background())
	require.NoError(t, err)
	require.False(t, ov.Findings.Known)
	require.True(t, ov.Suppressions.Known)
}

func TestGet_ServesFromCacheWithinTheWindow(t *testing.T) {
	src, ff := goodSources()
	now := t0
	svc := newTestService(src, &now)

	first, err := svc.Get(context.Background())
	require.NoError(t, err)
	now = t0.Add(goodTTL - time.Second)
	second, err := svc.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, first, second)
	require.EqualValues(t, 1, ff.calls.Load())

	now = t0.Add(goodTTL)
	third, err := svc.Get(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 2, ff.calls.Load(), "a stale cache is refreshed")
	require.Equal(t, now, third.GeneratedAt)
}

// An overview with a failed section is held only briefly, so recovery shows
// within seconds and a failing store is still not hit by every call.
func TestGet_DegradedOverviewIsRetriedSoon(t *testing.T) {
	src, _ := goodSources()
	ff := &fakeFindings{err: errors.New("store down")}
	src.Findings = ff
	now := t0
	svc := newTestService(src, &now)

	ov, err := svc.Get(context.Background())
	require.NoError(t, err)
	require.False(t, ov.Findings.Known)

	now = t0.Add(degradedTTL - time.Second)
	_, err = svc.Get(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 1, ff.calls.Load(), "served from the short cache")

	ff.err = nil
	ff.sum = finding.Summary{Total: 5}
	now = t0.Add(degradedTTL)
	ov, err = svc.Get(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 2, ff.calls.Load())
	require.True(t, ov.Findings.Known, "the recovered section shows without waiting a minute")
}

// A caller that gives up does not take the shared read down with it: the read
// finishes and the next caller is served from what it stored.
func TestGet_CancelledCallerDoesNotSpoilTheSharedRead(t *testing.T) {
	src, ff := goodSources()
	svc := NewService(src)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = svc.Get(ctx)

	ov, err := svc.Get(context.Background())
	require.NoError(t, err)
	require.True(t, ov.Findings.Known)
	require.EqualValues(t, 1, ff.calls.Load(), "the second caller shared the first read")
}

func TestGet_ReadsAreBoundedByTheSectionTimeout(t *testing.T) {
	src, _ := goodSources()
	src.Connectors = blockingConnectors{}
	svc := NewService(src)
	svc.sectionTimeout = 50 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	ov, err := svc.Get(ctx)
	require.NoError(t, err)
	require.False(t, ov.Connectors.Known)
	require.True(t, ov.Findings.Known)
	require.Less(t, time.Since(start), 5*time.Second)
}

type blockingConnectors struct{}

func (blockingConnectors) List(ctx context.Context, _ bool) ([]connector.Connector, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// The source says when it hit its limit; the overview does not guess from the
// number of events, which can be smaller than the limit after the source drops
// non-inventory rows.
func TestGet_TruncatedDriftReadIsALowerBound(t *testing.T) {
	cases := []struct {
		name      string
		events    int
		truncated bool
	}{
		{"few events, truncated by the source", 3, true},
		{"limit-sized, not truncated", driftFetchLimit, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src, _ := goodSources()
			events := make([]asset.DriftEvent, tc.events)
			for i := range events {
				events[i] = asset.DriftEvent{Kind: asset.DriftKindNewAsset, AssetID: "id", DetectedAt: t0}
			}
			src.Drift = fakeDrift{events: events, truncated: tc.truncated}
			now := t0
			ov, err := newTestService(src, &now).Get(context.Background())
			require.NoError(t, err)
			require.Equal(t, tc.truncated, ov.Changes.CountsAtLeast)
			require.Equal(t, tc.truncated, strings.Contains(ov.Text(), "lower bounds"))
			require.LessOrEqual(t, len(ov.Changes.Events), MaxChangeEvents)
		})
	}
}

// A capped feed of first sightings holds none of the changes. Each kind is
// counted from its own read, as the Drift page's chips and Home are, so MCP's
// get_estate_overview and the UI give the same counts; the change the cap left
// out leads the events, and a name read for the first time ranks with first
// sightings, below it.
func TestGet_CappedDriftFeedCountsEachKindFromItsOwnRead(t *testing.T) {
	src, _ := goodSources()
	sightings := make([]asset.DriftEvent, driftFetchLimit)
	for i := range sightings {
		sightings[i] = asset.DriftEvent{Kind: asset.DriftKindNewAsset, AssetID: fmt.Sprintf("snap-%03d", i), DetectedAt: t0}
	}
	changed := []asset.DriftEvent{
		{Kind: asset.DriftKindChanged, AssetID: "aws:123456789012", AssetName: "staging", Field: "name", FirstRecorded: true, DetectedAt: t0},
		{Kind: asset.DriftKindChanged, AssetID: "i-0abc1234", AssetName: "web-2", Field: "name", DetectedAt: t0.Add(-time.Minute)},
	}
	src.Drift = fakeDrift{events: sightings, truncated: true, byKind: map[asset.DriftKind]asset.DriftRead{
		asset.DriftKindNewAsset:        {Events: sightings, Truncated: true},
		asset.DriftKindChanged:         {Events: changed},
		asset.DriftKindNewExposure:     {},
		asset.DriftKindRemovedExposure: {},
	}}
	now := t0
	ov, err := newTestService(src, &now).Get(context.Background())
	require.NoError(t, err)
	// The UI's chips: new_asset from its own (cut) read, changed from its own.
	require.Equal(t, map[string]int{"new_asset": driftFetchLimit, "changed": 2}, ov.Changes.ByKind)
	require.True(t, ov.Changes.CountsAtLeast, "the new_asset read was cut")
	require.Equal(t, "i-0abc1234", ov.Changes.Events[0].AssetID, "the rename the cap left out leads")
	ranked := ChangesSection{Known: true, ByKind: map[string]int{"changed": 1}, Events: []ChangeEvent{{Kind: "changed", Asset: "staging", AssetID: "aws:123456789012", Field: "name", FirstRecorded: true}}}
	require.Contains(t, ranked.line(), "name first recorded, not a rename")
	for _, e := range ov.Changes.Events[1:] {
		require.Equal(t, "new_asset", e.Kind, "a first-recorded name ranks with first sightings")
	}

	src.Drift = fakeDrift{events: sightings, truncated: true, kindErr: errors.New("store down")}
	ov, err = newTestService(src, &now).Get(context.Background())
	require.NoError(t, err)
	require.False(t, ov.Changes.Known, "a failed kind read is unknown, never a count of 0")
}

func TestGet_ChangesErrorIsWrappedOnce(t *testing.T) {
	src, _ := goodSources()
	src.Drift = fakeDrift{err: errors.New("store down")}
	now := t0
	svc := newTestService(src, &now)
	_, err := svc.changes(context.Background())
	require.Equal(t, "read changes: store down", err.Error())
}

// gatedFindings blocks every Summary call until release closes, and counts the
// calls that reached it.
type gatedFindings struct {
	release chan struct{}
	started chan struct{}
	calls   atomic.Int32
	err     error
}

func newGatedFindings(err error) *gatedFindings {
	return &gatedFindings{release: make(chan struct{}), started: make(chan struct{}, 64), err: err}
}

func (g *gatedFindings) Summary(ctx context.Context, _ finding.Filter) (finding.Summary, error) {
	g.calls.Add(1)
	g.started <- struct{}{}
	select {
	case <-g.release:
	case <-ctx.Done():
		return finding.Summary{}, ctx.Err()
	}
	return finding.Summary{Total: 1}, g.err
}

type getResult struct {
	ov  Overview
	err error
}

func getConcurrently(svc *Service, n int, ctx context.Context) <-chan getResult {
	out := make(chan getResult, n)
	for i := 0; i < n; i++ {
		go func() {
			ov, err := svc.Get(ctx)
			out <- getResult{ov, err}
		}()
	}
	return out
}

func TestGet_ConcurrentCallersShareOneRead(t *testing.T) {
	gate := newGatedFindings(nil)
	svc := NewService(Sources{Findings: gate})
	const callers = 40
	results := getConcurrently(svc, callers, context.Background())

	<-gate.started
	close(gate.release)
	for i := 0; i < callers; i++ {
		res := <-results
		require.NoError(t, res.err)
		require.True(t, res.ov.Findings.Known)
	}
	require.EqualValues(t, 1, gate.calls.Load(), "one underlying read for every caller")

	_, err := svc.Get(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 1, gate.calls.Load(), "the result is cached")
}

func TestGet_CancelledWaiterReturnsPromptlyAndOthersAreServed(t *testing.T) {
	gate := newGatedFindings(nil)
	svc := NewService(Sources{Findings: gate})
	patient := getConcurrently(svc, 5, context.Background())
	<-gate.started

	ctx, cancel := context.WithCancel(context.Background())
	impatient := getConcurrently(svc, 1, ctx)
	cancel()
	select {
	case res := <-impatient:
		require.ErrorIs(t, res.err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled caller kept waiting for the shared read")
	}

	close(gate.release)
	for i := 0; i < 5; i++ {
		res := <-patient
		require.NoError(t, res.err)
		require.True(t, res.ov.Findings.Known)
	}
	require.EqualValues(t, 1, gate.calls.Load())
}

func TestGet_CancelledStarterDoesNotCancelTheRead(t *testing.T) {
	gate := newGatedFindings(nil)
	svc := NewService(Sources{Findings: gate})
	ctx, cancel := context.WithCancel(context.Background())
	starter := getConcurrently(svc, 1, ctx)
	<-gate.started
	cancel()
	require.ErrorIs(t, (<-starter).err, context.Canceled)

	other := getConcurrently(svc, 1, context.Background())
	close(gate.release)
	res := <-other
	require.NoError(t, res.err)
	require.True(t, res.ov.Findings.Known, "the read outlived the caller that started it")
}

func TestGet_TotalFailureIsNotRereadWithinTheRetryWindow(t *testing.T) {
	gate := newGatedFindings(errors.New("store down"))
	svc := NewService(Sources{Findings: gate})
	const callers = 20
	results := getConcurrently(svc, callers, context.Background())
	<-gate.started
	close(gate.release)
	for i := 0; i < callers; i++ {
		require.ErrorIs(t, (<-results).err, ErrUnavailable)
	}
	for i := 0; i < callers; i++ {
		_, err := svc.Get(context.Background())
		require.ErrorIs(t, err, ErrUnavailable)
	}
	require.EqualValues(t, 1, gate.calls.Load(), "the failure is remembered")
}

func TestGet_TotalFailureIsRetriedAfterTheRetryWindow(t *testing.T) {
	ff := &fakeFindings{err: errors.New("store down")}
	now := t0
	svc := newTestService(Sources{Findings: ff}, &now)
	_, err := svc.Get(context.Background())
	require.ErrorIs(t, err, ErrUnavailable)

	now = t0.Add(degradedTTL - time.Second)
	_, err = svc.Get(context.Background())
	require.ErrorIs(t, err, ErrUnavailable)
	require.EqualValues(t, 1, ff.calls.Load())

	ff.err = nil
	now = t0.Add(degradedTTL)
	ov, err := svc.Get(context.Background())
	require.NoError(t, err)
	require.True(t, ov.Findings.Known)
	require.EqualValues(t, 2, ff.calls.Load())
}

// The cache time is when the read finished, not when it started: a read that
// took longer than the TTL still serves its result for the full TTL.
func TestGet_TTLCountsFromWhenTheReadCompletes(t *testing.T) {
	ff := &fakeFindings{sum: finding.Summary{Total: 1}}
	now := t0
	svc := newTestService(Sources{Findings: slowClockFindings{inner: ff, now: &now, advance: 2 * goodTTL}}, &now)
	ov, err := svc.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, t0, ov.GeneratedAt)

	_, err = svc.Get(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 1, ff.calls.Load(), "served from the cache stamped at completion")
}

type slowClockFindings struct {
	inner   *fakeFindings
	now     *time.Time
	advance time.Duration
}

func (s slowClockFindings) Summary(ctx context.Context, f finding.Filter) (finding.Summary, error) {
	sum, err := s.inner.Summary(ctx, f)
	*s.now = s.now.Add(s.advance)
	return sum, err
}

// While a refresh is running, a caller holding a recent overview is given it
// after a short wait instead of waiting out the read.
func TestGet_ServesTheRecentOverviewWhileARefreshRuns(t *testing.T) {
	gate := newGatedFindings(nil)
	close(gate.release)
	now := t0
	svc := newTestService(Sources{Findings: gate}, &now)
	first, err := svc.Get(context.Background())
	require.NoError(t, err)

	gate.release = make(chan struct{})
	now = t0.Add(goodTTL)
	got, err := svc.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, first, got, "the older overview, not a hang")
	require.EqualValues(t, 2, gate.calls.Load())
}

// A cache hit must read the overview under the lock: a refresh replaces it
// concurrently. Fails under -race if the hit path reads it after unlocking.
func TestGet_CacheHitsDoNotRaceWithRefreshes(t *testing.T) {
	src, _ := goodSources()
	var offset atomic.Int64
	svc := NewService(src)
	svc.now = func() time.Time { return t0.Add(time.Duration(offset.Load())) }
	_, err := svc.Get(context.Background())
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 2000; j++ {
				_, err := svc.Get(context.Background())
				require.NoError(t, err)
			}
		}()
	}
	for j := 0; j < 500; j++ {
		offset.Add(int64(goodTTL))
		_, err := svc.Get(context.Background())
		require.NoError(t, err)
	}
	wg.Wait()
}
