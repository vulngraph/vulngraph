package asset

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The coverage count decides whether "no repository depends on this package" is
// a measurement. It must count each repository once, only repositories their
// owner's latest sweep listed (a deleted one lingers in the table), only live
// inventory rows, and a repository whose edges have aged out as unread.
func TestRepoSBOMCoverageCountsQueryShape(t *testing.T) {
	q := repoSBOMCoverageCounts
	require.Contains(t, q, inventoryReadCond)
	require.Contains(t, q, "uniqExact(id)")
	require.Contains(t, q, "argMax(JSONExtractString(metadata, 'sbom_coverage'), synced_at)")
	require.Contains(t, q, "max(seen) OVER (PARTITION BY splitByChar('/', id)[1]) AS owner_seen",
		"the listing window is anchored per owner, so a live connector cannot push a dead one's repositories out")
	require.Contains(t, q, "WHERE seen > owner_seen - INTERVAL 72000 SECOND")
	require.Contains(t, q, "if(seen > now() - INTERVAL 172800 SECOND, cov, '') AS bucket",
		"a repository not seen within the edge freshness window is unread whatever its stamp says")
	require.Contains(t, q, "GROUP BY bucket")
	require.NotContains(t, strings.ToUpper(q), "FINAL")
}

func TestAddCoverageBucket(t *testing.T) {
	for _, tc := range []struct {
		coverage string
		want     RepoSBOMCoverage
	}{
		{SBOMCoverageComplete, RepoSBOMCoverage{Read: 3}},
		{SBOMCoverageNotEnabled, RepoSBOMCoverage{NotEnabled: 3}},
		{SBOMCoverageArchived, RepoSBOMCoverage{}},
		{"unknown", RepoSBOMCoverage{Unread: 3}},
		{"", RepoSBOMCoverage{Unread: 3}},
		{"rate_limited", RepoSBOMCoverage{Unread: 3}},
	} {
		t.Run(tc.coverage, func(t *testing.T) {
			var got RepoSBOMCoverage
			addCoverageBucket(&got, tc.coverage, 3)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestRepoSBOMCoverageTotalExcludesRepositoriesThatCannotBeRead(t *testing.T) {
	c := RepoSBOMCoverage{Read: 8, Unread: 2, NotEnabled: 40}
	require.Equal(t, uint64(10), c.Total())
}
