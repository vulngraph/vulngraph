package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

var (
	gapNow     = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	gapCreated = gapNow.Add(-30 * 24 * time.Hour)
	gapReads   = scopeReadTimes{known: true, at: map[string]time.Time{
		"eu-west-1": gapNow.Add(-time.Hour), "global": gapNow.Add(-time.Hour), "af-south-1": gapNow.Add(-48 * time.Hour),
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
	res.UnreachableScopes = append(res.UnreachableScopes, "af-south-1")
	assert.Equal(t, []string{"me-south-1"}, unreachableGap(res, gapReads, gapCreated, gapNow),
		"never read in full, unreachable past the window: excluded; one read in full before is not")

	assert.Empty(t, unreachableGap(res, gapReads, gapNow.Add(-time.Hour), gapNow),
		"a connector younger than the window has not been unreachable for 24h")
	assert.Empty(t, unreachableGap(res, scopeReadTimes{}, gapCreated, gapNow),
		"unknown read times are not 'never read'")

	withAsset := unreachableRegionSweep()
	withAsset.Assets = []asset.Asset{{ID: "fn", Region: "me-south-1"}}
	assert.Empty(t, unreachableGap(withAsset, gapReads, gapCreated, gapNow),
		"a region something was collected from has inventory, so it is not a gap")
}

// The production case: one opt-in region unreachable on every sync. The sync
// records as complete with no note, so the partial streak ends, and the
// region is kept as a named gap.
func TestSweepRecordFor_UnreachableRegionIsANamedGap(t *testing.T) {
	rec := sweepRecordFor(unreachableRegionSweep(), true, true, "", "", gapReads, gapCreated, gapNow)
	assert.False(t, rec.partial, "the region alone no longer holds the connector partial")
	assert.Empty(t, rec.note)
	assert.Empty(t, rec.cause)
	assert.Equal(t, []string{"me-south-1"}, rec.gap, "the region is named, never dropped")
}

func TestSweepRecordFor_AnyOtherShortfallStaysPartial(t *testing.T) {
	for name, tc := range map[string]struct {
		res                 func() collect.Result
		ok                  bool
		budgetNote, ciemGap string
	}{
		"the deadline also cut it": {res: unreachableRegionSweep, ok: true, budgetNote: "collection exceeded its time budget (20m0s)"},
		"CIEM evidence unread":     {res: unreachableRegionSweep, ok: true, ciemGap: "an account's SCPs could not be read"},
		"a permission gap too": {res: func() collect.Result {
			r := unreachableRegionSweep()
			r.BudgetOnly = false
			return r
		}, ok: true},
		"another region unread": {res: func() collect.Result {
			r := unreachableRegionSweep()
			r.UnreadScopes = append(r.UnreadScopes, "us-east-2")
			return r
		}, ok: true},
		"a failed sync": {res: unreachableRegionSweep, ok: false},
	} {
		t.Run(name, func(t *testing.T) {
			rec := sweepRecordFor(tc.res(), tc.ok, true, tc.budgetNote, tc.ciemGap, gapReads, gapCreated, gapNow)
			assert.True(t, rec.partial)
			assert.NotEmpty(t, rec.note, "the shortfall is explained")
			assert.Equal(t, []string{"me-south-1"}, rec.gap, "the gap is still named")
		})
	}
}

func TestSweepRecordFor_YoungConnectorStaysPartial(t *testing.T) {
	rec := sweepRecordFor(unreachableRegionSweep(), true, true, "", "", gapReads, gapNow.Add(-time.Hour), gapNow)
	assert.True(t, rec.partial, "under 24h an unreachable region is still in progress")
	assert.Empty(t, rec.gap)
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
