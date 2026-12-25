package enrich

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// TestCostAtRiskDefaultIsHighBand pins the cost-at-risk default floor to the
// high band. The Cost page once filtered at the band (61) while MCP
// get_cost_summary used the endpoint default (60), so the two counted
// different populations under the same name.
func TestCostAtRiskDefaultIsHighBand(t *testing.T) {
	require.Equal(t, ThresholdHigh, finding.CostAtRiskDefaultMinScore)
}
