package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
)

var (
	gapNow     = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	gapCreated = gapNow.Add(-30 * 24 * time.Hour)
	gapReads   = scopeReadTimes{known: true, at: map[string]time.Time{
		"eu-west-1": gapNow.Add(-time.Hour), "global": gapNow.Add(-time.Hour), "af-south-1": gapNow.Add(-48 * time.Hour),
	}}
	// gapRuns: me-south-1 and af-south-1 have been unreachable on every
	// sweep for two days, ap-east-1 only since an hour ago.
	gapRuns = unreachableRuns{known: true, since: map[string]time.Time{
		"me-south-1": gapNow.Add(-48 * time.Hour), "af-south-1": gapNow.Add(-48 * time.Hour), "ap-east-1": gapNow.Add(-time.Hour),
	}}
)

// unreachableRegionSweep is a sweep that read every region but me-south-1,
// whose endpoints the collector's network cannot reach.
func unreachableRegionSweep() collect.Result {
	return collect.Result{Partial: true, BudgetOnly: true, ReadScopes: []string{"eu-west-1", "global"},
		UnreadScopes: []string{"me-south-1"}, UnreachableScopes: []string{"me-south-1"},
		PartialReasons: []string{"1 region not fully read, unreachable from the collector's network: me-south-1 (EC2 endpoint: connection timed out)"}}
}

func TestUnreachableGap(t *testing.T) {
	res := unreachableRegionSweep()
	res.UnreachableScopes = append(res.UnreachableScopes, "af-south-1", "ap-east-1")
	assert.Equal(t, []string{"me-south-1"}, unreachableGap(res, gapReads, gapRuns, gapNow),
		"unreachable on every sweep for over a day and never read: excluded; one read in full before, or unreachable only an hour, is not")

	assert.Empty(t, unreachableGap(res, scopeReadTimes{}, gapRuns, gapNow), "unknown read times are not 'never read'")
	assert.Empty(t, unreachableGap(res, gapReads, unreachableRuns{}, gapNow), "unknown runs exclude nothing")
	assert.Empty(t, unreachableGap(res, gapReads, unreachableRuns{known: true}, gapNow),
		"one transient dial failure starts a run and excludes nothing")

	withAsset := unreachableRegionSweep()
	withAsset.Assets = []asset.Asset{{ID: "fn", Region: "me-south-1"}}
	assert.Empty(t, unreachableGap(withAsset, gapReads, gapRuns, gapNow),
		"a region something was collected from has inventory, so it is not a gap")
}

func TestReachedScopes(t *testing.T) {
	res := collect.Result{ReadScopes: []string{"eu-west-1"}, UnreadScopes: []string{"me-south-1", "us-east-2"},
		UnreachableScopes: []string{"me-south-1"}}
	assert.Equal(t, []string{"eu-west-1", "us-east-2"}, reachedScopes(res),
		"a scope read, or left unread for anything but its reach, ends its unreachable run")
}

type fakeRunStore struct {
	since       map[string]time.Time
	readErr     error
	unreachable []string
	reached     []string
}

func (f *fakeRunStore) UnreachableScopes(context.Context, string) (map[string]time.Time, error) {
	return f.since, f.readErr
}

func (f *fakeRunStore) RecordUnreachableScopes(_ context.Context, _ string, unreachable, reached []string, _ time.Time) error {
	f.unreachable, f.reached = unreachable, reached
	return nil
}

// The production case: one opt-in region unreachable on every sync. The sweep
// is gap-only, records its reach, and records as complete with no note.
func TestObserveCoverageGap_UnreachableRegionIsANamedGap(t *testing.T) {
	store := &fakeRunStore{since: gapRuns.since}
	gap := observeCoverageGap(context.Background(), store, "conn", unreachableRegionSweep(), gapReads, "", "", gapNow)
	assert.True(t, gap.only)
	assert.Equal(t, []string{"me-south-1"}, gap.regions, "the region is named, never dropped")
	assert.Equal(t, []string{"me-south-1"}, store.unreachable)
	assert.Equal(t, []string{"eu-west-1", "global"}, store.reached)

	rec := sweepRecordFor(unreachableRegionSweep(), gap, false, "", "", gapReads, gapCreated, gapNow)
	assert.False(t, rec.partial, "the region alone no longer holds the connector partial")
	assert.Empty(t, rec.note)
	assert.Empty(t, rec.cause)
	assert.Equal(t, []string{"me-south-1"}, rec.gap)
	assert.True(t, rec.notClean, "a gap-only sweep never grows the clean no-op backoff")

	unreadable := &fakeRunStore{readErr: errors.New("connection refused")}
	assert.False(t, observeCoverageGap(context.Background(), unreadable, "conn", unreachableRegionSweep(), gapReads, "", "", gapNow).only,
		"runs that cannot be read exclude nothing")
	assert.Equal(t, []string{"me-south-1"}, unreadable.unreachable, "the sweep's reach is still recorded")
}

func TestObserveCoverageGap_AnyOtherShortfallStaysPartial(t *testing.T) {
	for name, tc := range map[string]struct {
		res                 func() collect.Result
		budgetNote, ciemGap string
	}{
		"the deadline also cut it": {res: unreachableRegionSweep, budgetNote: "collection exceeded its time budget (20m0s)"},
		"CIEM evidence unread":     {res: unreachableRegionSweep, ciemGap: "an account's SCPs could not be read"},
		"a permission gap too": {res: func() collect.Result {
			r := unreachableRegionSweep()
			r.BudgetOnly = false
			return r
		}},
		"another region unread": {res: func() collect.Result {
			r := unreachableRegionSweep()
			r.UnreadScopes = append(r.UnreadScopes, "us-east-2")
			return r
		}},
	} {
		t.Run(name, func(t *testing.T) {
			gap := observeCoverageGap(context.Background(), &fakeRunStore{since: gapRuns.since}, "conn", tc.res(), gapReads, tc.budgetNote, tc.ciemGap, gapNow)
			assert.False(t, gap.only)
			rec := sweepRecordFor(tc.res(), gap, true, tc.budgetNote, tc.ciemGap, gapReads, gapCreated, gapNow)
			assert.True(t, rec.partial)
			assert.NotEmpty(t, rec.note, "the shortfall is explained")
			assert.Equal(t, []string{"me-south-1"}, rec.gap, "the gap is still named")
		})
	}
}

// A gap-only sweep reconciles like a complete one: a deleted instance in a
// read region is retired, and the gap region, which no scope proved complete,
// keeps its stored rows.
func TestGapOnlySweep_RetiresDeletionsInReadRegionsOnly(t *testing.T) {
	stored := map[string]connector.StoredAssetHash{
		"sg-gone":   {AssetType: "security_group", Region: "eu-west-1"},
		"sg-in-gap": {AssetType: "security_group", Region: "me-south-1"},
	}
	res := unreachableRegionSweep()
	res.MarkComplete("eu-west-1/ec2:security-groups", []string{"security_group"}, 0)
	gap := observeCoverageGap(context.Background(), &fakeRunStore{since: gapRuns.since}, "conn", res, gapReads, "", "", gapNow)
	require.True(t, gap.only)
	res.Partial = false // as the sync does for a gap-only sweep

	store, findings := &delStore{}, &resolveRecorder{}
	reconcileDeletions(t.Context(), store, findings, "conn", connector.TypeAWS, res, stored, time.Now(), false)
	assert.Equal(t, []string{"sg-gone"}, store.deleted, "the read region's deletion is retired")
	assert.NotContains(t, store.recorded, "sg-in-gap", "nothing in the gap region is retired")
	assert.Positive(t, findings.resolved)
}

type fakeGapStore struct {
	excluded, unreachable []string
	err                   error
}

func (f *fakeGapStore) SetExcludedRegions(_ context.Context, _ string, excluded, unreachable []string) error {
	f.excluded, f.unreachable = excluded, unreachable
	return f.err
}

func TestRecordCoverageGaps(t *testing.T) {
	store := &fakeGapStore{}
	recordCoverageGaps(context.Background(), store, "conn", map[string]string{"excluded_regions": "ap-east-1, il-central-1"}, []string{"me-south-1"})
	require.Equal(t, []string{"ap-east-1", "il-central-1"}, store.excluded)
	require.Equal(t, []string{"me-south-1"}, store.unreachable)

	failing := &fakeGapStore{err: errors.New("connection refused")}
	recordCoverageGaps(context.Background(), failing, "conn", nil, nil)
	require.Empty(t, failing.excluded, "a failed write is logged, not fatal")
}
