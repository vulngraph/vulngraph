package assetctx

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/alertctx"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// alertAsset serves testAsset to alertctx: its index, hydration and exposure.
type alertAsset struct{}

func (alertAsset) LiveIDs(_ context.Context, ids []string) ([]string, error) { return ids, nil }
func (alertAsset) IDsByAttribute(context.Context, []string, []string) ([]string, bool, error) {
	return nil, false, nil
}
func (alertAsset) ByIDs(context.Context, []string) ([]asset.Asset, error) {
	return []asset.Asset{testAsset}, nil
}
func (alertAsset) ExposureTier(context.Context, asset.Asset) (string, error) {
	return asset.PublicAccessNone, nil
}
func (alertAsset) BlastRadius(context.Context, string, int) (asset.BlastRadius, error) {
	return asset.BlastRadius{}, errors.New("not walked here")
}

// get_alert_context and investigate_resource state one total, critical count
// and KEV count for the same resource, past both of their pages, and neither
// counts a runtime alert among them (ADR 103).
func TestAlertContextAndInvestigateAgreeOnFindingCounts(t *testing.T) {
	var fs []finding.Finding
	for i := range 250 {
		f := finding.Finding{ID: fmt.Sprintf("f%03d", i), ResourceID: testAsset.ID, Severity: finding.SeverityHigh, Score: uint8(90 - i%50)}
		if i%10 == 0 {
			f.Severity = finding.SeverityCritical
		}
		if i%25 == 0 {
			f.KnownExploited = true
		}
		fs = append(fs, f)
	}
	for i := range 3 {
		fs = append(fs, finding.Finding{ID: fmt.Sprintf("%s%d", finding.AlertOnlyIDPrefix, i), Source: finding.AlertOnlySource,
			ResourceID: testAsset.ID, Severity: finding.SeverityCritical})
	}
	findings := assetFindingsByID(fs...)

	out := NewService(fakeBlast{a: testAsset}, findings).WithFindingCounts(findings).Investigate(context.Background(), testAsset, match, 20)
	res, err := alertctx.NewService(alertAsset{}, alertAsset{}, alertAsset{}, findings).WithFindingCounts(findings).
		Context(context.Background(), []string{testAsset.ID})
	require.NoError(t, err)
	require.Len(t, res.Assets, 1)
	alert := res.Assets[0].Findings

	require.Equal(t, 250, out["findings_count"])
	require.Equal(t, out["findings_count"], alert.Total, "one total on both tools")
	require.False(t, alert.Truncated)
	require.Equal(t, 25, alert.BySeverity["critical"])
	require.Equal(t, 10, alert.KnownExploited)
	require.Contains(t, out["investigation_summary"], fmt.Sprintf("250 findings (%d critical, %d KEV", alert.BySeverity["critical"], alert.KnownExploited))
	require.Equal(t, 3, alert.RuntimeAlerts, "runtime alerts are counted apart")

	// A page both tools read whole: each counts it, leaving the alerts out.
	small := assetFindingsByID(append(fs[:5:5], fs[250:]...)...)
	out = NewService(fakeBlast{a: testAsset}, small).WithFindingCounts(small).Investigate(context.Background(), testAsset, match, 20)
	res, err = alertctx.NewService(alertAsset{}, alertAsset{}, alertAsset{}, small).WithFindingCounts(small).
		Context(context.Background(), []string{testAsset.ID})
	require.NoError(t, err)
	require.Equal(t, 5, out["findings_count"])
	require.Equal(t, out["findings_count"], res.Assets[0].Findings.Total)
}
