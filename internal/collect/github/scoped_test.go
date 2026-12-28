package github

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
)

const testInstallation = "67890" // validConfig's installation_id

// normalizedSweep drops what legitimately differs between two sweeps of one
// installation (the clock, durations, the split's own installation scope)
// and sorts what has no order.
func normalizedSweep(r collect.Result) collect.Result {
	for i := range r.Assets {
		r.Assets[i].DiscoveredAt, r.Assets[i].LastSeen = time.Time{}, time.Time{}
	}
	slices.SortFunc(r.Assets, func(a, b asset.Asset) int { return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Type, b.Type)) })
	slices.SortFunc(r.Edges, func(a, b asset.Edge) int {
		return cmp.Compare(a.SrcID+a.EdgeType+a.DstID, b.SrcID+b.EdgeType+b.DstID)
	})
	slices.SortFunc(r.CompletedEnumerations, func(a, b collect.ScopeEnumeration) int { return cmp.Compare(a.Scope, b.Scope) })
	for i := range r.Findings {
		r.Findings[i].FirstDetectedAt, r.Findings[i].DetectedAt = time.Time{}, time.Time{}
	}
	slices.SortFunc(r.Findings, func(a, b finding.Finding) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(r.ClosedFindings, func(a, b collect.FindingClosure) int { return cmp.Compare(a.ID, b.ID) })
	r.ReadScopes = slices.DeleteFunc(slices.Clone(r.ReadScopes), func(s string) bool { return s == testInstallation })
	slices.Sort(r.ReadScopes)
	slices.Sort(r.PartialReasons)
	slices.Sort(r.UndecidedFindings)
	r.ScopeDurations = nil
	return r
}

// spooledPart is p as the run reads it back from Postgres.
func spooledPart(t *testing.T, p collect.Part) collect.Part {
	t.Helper()
	b, err := collect.EncodePart(p)
	require.NoError(t, err)
	out, err := collect.DecodePart(b)
	require.NoError(t, err)
	return out
}

// testUnits splits n repositories (fakeGitHub's org/repo0..) into the
// installation unit and batches of size.
func testUnits(n, size int) [][]string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("org/repo%d", i)
	}
	units := [][]string{{testInstallation}}
	for start := 0; start < n; start += size {
		units = append(units, names[start:min(start+size, n)])
	}
	return units
}

func collectUnits(t *testing.T, ctx func() (context.Context, context.CancelFunc), c *Collector, units [][]string) []collect.Part {
	t.Helper()
	var parts []collect.Part
	for _, u := range units {
		uctx, cancel := ctx()
		p, err := c.CollectScopes(uctx, validConfig(t), u)
		cancel()
		require.NoError(t, err)
		parts = append(parts, spooledPart(t, p))
	}
	return parts
}

func background() (context.Context, context.CancelFunc) {
	return context.WithCancel(context.Background())
}

// An installation read as an installation unit and repository batches,
// spooled and joined, is the installation one sweep reads: the same
// inventory, findings, closures and claims.
func TestSplitSweepEqualsTheSingleJobSweep(t *testing.T) {
	srv := fakeGitHub(t, 7)
	single, err := newTestCollector(srv).Collect(context.Background(), validConfig(t))
	require.NoError(t, err)
	require.NotEmpty(t, single.CompletedEnumerations)

	c := newTestCollector(srv)
	joined, err := c.Join(context.Background(), nil, collectUnits(t, background, c, testUnits(7, 3)), nil)
	require.NoError(t, err)
	assert.Equal(t, normalizedSweep(single), normalizedSweep(joined))
	assert.Contains(t, joined.ReadScopes, testInstallation, "the installation unit's scope is read")
}

// A batch that never reported leaves its repositories unread, so the
// installation's own listings, which would retire every repository a part
// did not return, are not claimed.
func TestJoin_UnreportedBatchClaimsNothingInstallationWide(t *testing.T) {
	srv := fakeGitHub(t, 7)
	c := newTestCollector(srv)
	units := testUnits(7, 3)
	parts := collectUnits(t, background, c, slices.Delete(slices.Clone(units), 2, 3))
	res, err := c.Join(context.Background(), nil, parts, units[2])
	require.NoError(t, err)
	for _, se := range res.CompletedEnumerations {
		assert.False(t, strings.HasPrefix(se.Scope, testInstallation+"/"), "an installation-wide claim with a batch unread: %s", se.Scope)
	}
	for _, a := range res.Assets {
		assert.NotContains(t, units[2], a.ID, "an asset of the unread batch")
	}
}

func TestJoin_UnreportedBudgetAndFailedUnits(t *testing.T) {
	parts := []collect.Part{{Carry: []byte(`{}`)}}
	c := &Collector{}
	ctx := collect.WithBudgetCutUnits(context.Background())
	res, err := c.Join(ctx, nil, parts, []string{"org/repo"})
	require.NoError(t, err)
	require.True(t, res.Partial)
	require.True(t, res.BudgetOnly)
	parts[0].Result = collect.Result{Partial: true, BudgetOnly: false}
	res, err = c.Join(ctx, nil, parts, []string{"org/repo"})
	require.NoError(t, err)
	require.False(t, res.BudgetOnly)
	res, err = c.Join(context.Background(), nil, parts, []string{"org/repo"})
	require.NoError(t, err)
	require.False(t, res.BudgetOnly)
}

// A part its own deadline cut claims nothing installation-wide either, even
// when it left no repository unread.
func TestJoin_CutPartClaimsNothingInstallationWide(t *testing.T) {
	srv := fakeGitHub(t, 4)
	c := newTestCollector(srv)
	parts := collectUnits(t, background, c, testUnits(4, 2))
	parts[1].Carry = []byte(strings.Replace(string(parts[1].Carry), `{`, `{"cut":true,`, 1))
	res, err := c.Join(context.Background(), nil, parts, nil)
	require.NoError(t, err)
	for _, se := range res.CompletedEnumerations {
		assert.False(t, strings.HasPrefix(se.Scope, testInstallation+"/"), "an installation-wide claim beside a cut part: %s", se.Scope)
	}
}

// delayed adds latency to every request, so a sweep's time is its requests'.
type delayed struct {
	base http.RoundTripper
	d    time.Duration
}

func (t delayed) RoundTrip(r *http.Request) (*http.Response, error) {
	time.Sleep(t.d)
	return t.base.RoundTrip(r)
}

// slowCollector serves srv one request at a time, each taking d.
func slowCollector(srv *httptest.Server, d time.Duration) *Collector {
	c := New()
	c.client = srv.Client()
	c.client.Transport = delayed{base: c.client.Transport, d: d}
	c.baseURL = srv.URL
	return c
}

// clearRateStates forgets every token's rate state, so each sweep paces from
// a fresh one (newTestCollector does the same).
func clearRateStates() {
	rateLimitStates.Range(func(k, _ any) bool {
		rateLimitStates.Delete(k)
		return true
	})
}

// The point of the split: an installation too large for one job's budget is
// read in full when each batch has a budget of its own. One sweep with the
// budget is cut; the same budget per unit reads every repository, and the
// installation's listings are claimed.
func TestSplitSweep_BatchesFinishWithinABudgetThatCutsOneSweep(t *testing.T) {
	prev := inFlightPerToken
	inFlightPerToken = map[string]int{resourceCore: 1, resourceGraphQL: 1}
	t.Cleanup(func() { inFlightPerToken = prev })
	const n = 48
	srv := fakeGitHub(t, n)

	clearRateStates()
	started := time.Now()
	whole, err := slowCollector(srv, 3*time.Millisecond).Collect(context.Background(), validConfig(t))
	require.NoError(t, err)
	require.False(t, whole.Partial)
	budget := time.Since(started) / 2

	withBudget := func() (context.Context, context.CancelFunc) { return context.WithTimeout(context.Background(), budget) }
	clearRateStates()
	ctx, cancel := withBudget()
	cut, err := slowCollector(srv, 3*time.Millisecond).Collect(ctx, validConfig(t))
	cancel()
	require.NoError(t, err)
	require.NotEmpty(t, cut.UnreadScopes, "the budget must cut one sweep, or the test proves nothing")

	clearRateStates()
	c := slowCollector(srv, 3*time.Millisecond)
	res, err := c.Join(context.Background(), nil, collectUnits(t, withBudget, c, testUnits(n, 4)), nil)
	require.NoError(t, err)
	assert.Empty(t, res.UnreadScopes, "a batch ran out of its budget")
	assert.Len(t, slices.DeleteFunc(slices.Clone(res.ReadScopes), func(s string) bool { return s == testInstallation }), n)
	assert.True(t, slices.ContainsFunc(res.CompletedEnumerations, func(se collect.ScopeEnumeration) bool {
		return se.Scope == testInstallation+"/github:repos"
	}), "the installation's repositories are claimed once every batch is in")
}

// PlanScopes leads with the installation unit and never makes a batch
// larger than repoBatchSize.
func TestPlanUnits(t *testing.T) {
	names := make([]string, 1044)
	for i := range names {
		names[i] = fmt.Sprintf("org/r%04d", i)
	}
	units := planUnits(testInstallation, names)
	require.Equal(t, []string{testInstallation}, units[0])
	total := 0
	for _, u := range units[1:] {
		assert.LessOrEqual(t, len(u), repoBatchSize)
		total += len(u)
	}
	assert.Equal(t, len(names), total, "every repository is in a unit")
	assert.Len(t, units, 1+(1044+repoBatchSize-1)/repoBatchSize)
}
