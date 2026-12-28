package finding_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A host's risk floor and its package rollup's floor say the same thing in the
// same words, so a consumer reading either one sees one reason.
func TestHostRiskBoundsMatchTheRollup(t *testing.T) {
	require.Equal(t, finding.BoundInventoryUnknown, asset.RiskBoundInventoryUnknown)
	require.Equal(t, finding.BoundCVENotMatchable, asset.RiskBoundCVENotMatchable)
}
