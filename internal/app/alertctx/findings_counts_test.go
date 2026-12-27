package alertctx

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type fakeCounts struct {
	c   finding.ResourceCounts
	err error
}

func (f fakeCounts) OpenCountsByResource(context.Context, string) (finding.ResourceCounts, error) {
	return f.c, f.err
}

// fullPage is a fetched page of exactly findingsFetchLimit criticals.
func fullPage() fakeFindings {
	page := make([]finding.Finding, findingsFetchLimit)
	for i := range page {
		page[i] = finding.Finding{ID: fmt.Sprintf("f%03d", i), ResourceID: instance.ID, Severity: finding.SeverityCritical, Score: 90}
	}
	return fakeFindings{byResource: map[string][]finding.Finding{instance.ID: page}}
}

// A full page is counted in full: total, severities and KEV are the asset's,
// the counts investigate_resource states, never the first page's sample.
func TestContext_FullPageIsCountedInFull(t *testing.T) {
	counts := fakeCounts{c: finding.ResourceCounts{Total: 24591, Critical: 309, KEV: 6, Alerts: 2,
		BySeverity: map[finding.Severity]int{finding.SeverityCritical: 309, finding.SeverityHigh: 24282}}}
	res, err := newSvc(standardStore(), standardBlast(), fullPage()).WithFindingCounts(counts).
		Context(context.Background(), []string{instance.ID})
	require.NoError(t, err)
	f := res.Assets[0].Findings
	assert.Equal(t, 24591, f.Total, "the alert-only findings are counted apart")
	assert.Equal(t, map[string]int{"critical": 309, "high": 24282}, f.BySeverity)
	assert.Equal(t, 6, f.KnownExploited)
	assert.Equal(t, 2, f.RuntimeAlerts)
	assert.False(t, f.Truncated, "counted in full")
	assert.Contains(t, res.Assets[0].Summary, "24591 open findings (309 critical, 24282 high), 6 known exploited")
	assert.NotContains(t, res.Assets[0].Summary, "at least")
}

// A failed count leaves the page's counts as the lower bound they say they are.
func TestContext_FailedCountStaysALowerBound(t *testing.T) {
	res, err := newSvc(standardStore(), standardBlast(), fullPage()).WithFindingCounts(fakeCounts{err: errors.New("ch down")}).
		Context(context.Background(), []string{instance.ID})
	require.NoError(t, err)
	f := res.Assets[0].Findings
	assert.True(t, f.Truncated)
	assert.Equal(t, findingsFetchLimit, f.Total)
	assert.Contains(t, res.Assets[0].Summary, "at least 200 open findings")
}
