package jobs

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A collector stamps an asset's first-seen time when collection starts, and
// the sync writes its row within the job timeout. asset.FirstSeenInsertMargin
// must cover that, or a correlation sweep whose view was taken before the row
// landed would be read as having evaluated it, and its empty blast walk and
// unreached node as measured.
func TestFirstSeenMarginCoversSyncTimeout(t *testing.T) {
	require.GreaterOrEqual(t, asset.FirstSeenInsertMargin, syncJobTimeout)
}
