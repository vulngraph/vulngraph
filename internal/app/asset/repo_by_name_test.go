package asset

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The by-name key read takes the latest row's name and reads the base table
// only: the derivation view would aggregate asset_finding_risk and
// asset_annotations whole for every lookup.
func TestAssetIDsByNameReadsLatestBaseRows(t *testing.T) {
	require.NotContains(t, assetIDsByName, "derivations", "hydration by id narrows the derivations; the key read must not join them")
	require.Contains(t, assetIDsByName, "HAVING argMax(name, synced_at) = ?", "the latest row's name decides")
	require.Contains(t, assetIDsByName, inventoryReadCond)
	require.NotContains(t, assetIDsByName, "FINAL")
	require.Equal(t, 3, strings.Count(assetIDsByName, "?"), "name twice, then the limit")
}
