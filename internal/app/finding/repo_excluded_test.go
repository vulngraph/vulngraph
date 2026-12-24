package finding

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Each compliance read holds the liveness gate exactly once, so the excluded
// scopes can replace it; their pairs bind last, after every other argument.
func TestExcluding_RewritesTheLivenessGate(t *testing.T) {
	for name, query := range map[string]string{
		"open checks":     fmt.Sprintf(distinctCheckIDs, "", "check_id != ''"),
		"resource sets":   fmt.Sprintf(openResourcesByCheck, "", "check_id IN (?)"),
		"resource counts": fmt.Sprintf(openResourceCounts, "", "check_id IN (?)"),
	} {
		t.Run(name, func(t *testing.T) {
			q, args, err := excluding(query, []any{"a"}, []ExcludedScope{{ConnectorID: "c1", Region: "ap-east-1"}, {ConnectorID: "c2", Region: "me-south-1"}})
			require.NoError(t, err)
			require.Contains(t, q, "(asset_connector, asset_region) IN ((?, ?), (?, ?))")
			require.NotContains(t, q, notVerifiedDead)
			require.Equal(t, []any{"a", "c1", "ap-east-1", "c2", "me-south-1"}, args)
			require.Equal(t, strings.Count(query, "?")+4, strings.Count(q, "?"), "one placeholder per bound value")
		})
	}

	q, args, err := excluding("SELECT 1", []any{"a"}, nil)
	require.NoError(t, err)
	require.Equal(t, "SELECT 1", q, "nothing excluded leaves the read as it was")
	require.Equal(t, []any{"a"}, args)

	_, _, err = excluding("SELECT 1", nil, []ExcludedScope{{ConnectorID: "c", Region: "r"}})
	require.Error(t, err, "a read without the gate must not quietly keep the excluded findings")
}
