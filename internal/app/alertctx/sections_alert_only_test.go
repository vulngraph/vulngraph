package alertctx

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A runtime alert is not an open critical finding to fix: it is counted
// apart, and never in the totals, the severity counts or the top lists.
func TestSummarizeFindings_RuntimeAlertsApart(t *testing.T) {
	f := summarizeFindings([]finding.Finding{
		{ID: "a", Severity: finding.SeverityHigh, Score: 40},
		{ID: finding.AlertOnlyIDPrefix + "1", Source: finding.AlertOnlySource, Severity: finding.SeverityCritical},
		{ID: finding.AlertOnlyIDPrefix + "2", Source: finding.AlertOnlySource, Severity: finding.SeverityCritical},
	}, false)
	require.Equal(t, 1, f.Total)
	require.Equal(t, 2, f.RuntimeAlerts)
	require.Equal(t, map[string]int{"high": 1}, f.BySeverity)
	require.Len(t, f.Top, 1)
	require.Equal(t, "a", f.Top[0].ID)
	require.Contains(t, findingsSentence(f), "and 2 runtime alerts")
}
