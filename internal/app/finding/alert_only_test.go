package finding

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Every findings read that feeds an asset's risk, the risk-sorted inventory or
// the enrichment backlog leaves alert-only findings out (ADR 103). A new read
// of that kind belongs in this list.
func TestRiskAndEnrichmentReadsExcludeAlertOnly(t *testing.T) {
	for name, q := range map[string]string{
		"baseRiskByResource":     baseRiskByResource,
		"signalsByResource":      signalsByResource,
		"riskByResourceForIDs":   riskByResourceForIDs,
		"riskiestResources":      riskiestResources,
		"unenrichedOpenFindings": unenrichedOpenFindings,
		"openIDsBehindCutoffQ":   openIDsBehindCutoffQ,
	} {
		require.Contains(t, q, NotAlertOnlyCond, name)
	}
	require.Equal(t, 1, strings.Count(signalsByResource, NotAlertOnlyCond),
		"the direct-signal half; the package rollup reads supply_chain only")
}

func TestAlertOnly(t *testing.T) {
	require.True(t, Finding{Source: AlertOnlySource}.AlertOnly())
	require.True(t, Finding{ID: AlertOnlyIDPrefix + "abc"}.AlertOnly())
	require.False(t, Finding{Source: "aws_guardduty", ID: "0123abcd"}.AlertOnly())
	require.True(t, AlertOnlyID("rt-0123"))
	require.False(t, AlertOnlyID("0123"))
}
