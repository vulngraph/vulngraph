package asset

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The coverage count decides whether "no repository depends on this package" is
// a measurement. It must count each repository once, only repositories the
// latest sweep listed (a deleted one lingers in the table), and only live
// inventory rows.
func TestRepoSBOMCoverageCountsQueryShape(t *testing.T) {
	q := repoSBOMCoverageCounts
	require.Contains(t, q, inventoryReadCond)
	require.Contains(t, q, "uniqExact(id)")
	require.Contains(t, q, "argMax(JSONExtractString(metadata, 'sbom_coverage'), synced_at)")
	require.Contains(t, q, "- INTERVAL 72000 SECOND", "the listing window is anchored to the newest repository row, never now()")
	require.Contains(t, q, "SELECT max(last_seen) FROM assets WHERE type = 'github_repo'")
	require.NotContains(t, strings.ToUpper(q), "FINAL")
}

func TestRepoSBOMCoverageTotalExcludesRepositoriesThatCannotBeRead(t *testing.T) {
	c := RepoSBOMCoverage{Read: 8, Unread: 2, NotEnabled: 40}
	require.Equal(t, uint64(10), c.Total())
}
