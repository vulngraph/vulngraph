package finding

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The graph-side signal rollup and the per-resource counts take a finding's
// resource from its latest row, as OpenPrivescCounts and byResourceIDsQuery
// do. Grouping by resource_id instead keeps a finding counted on every
// resource its stale rows still name.
func TestResourceRollupsUseLatestResource(t *testing.T) {
	require.NotContains(t, signalsByResource, "GROUP BY source, id, resource_id",
		"resource_id must not be a group key: each stale row's resource becomes its own open group")
	require.Equal(t, 3, strings.Count(signalsByResource, "argMax(resource_id, synced_at) AS cur_resource"),
		"every findings half reads the latest row's resource")
	require.Equal(t, 3, strings.Count(signalsByResource, "GROUP BY source, id\n"),
		"every half collapses on the table's sort key, so the aggregation stays in order")
	require.Equal(t, 3, strings.Count(signalsByResource, "HAVING cur_resource != ''"),
		"an empty resource is dropped after the collapse, so a latest row that cleared it decides")
	require.NotContains(t, signalsByResource, "WHERE resource_id != ''",
		"filtering before the collapse drops a latest row with no resource and lets an older row's resource win")

	require.Contains(t, openCountsByResource, "WHERE id IN (SELECT id FROM findings WHERE resource_id = ?)\n\t\tGROUP BY id",
		"the findings side collapses every version of each candidate, not only the rows on the resource")
	require.Contains(t, openCountsByResource, "HAVING argMax(resource_id, synced_at) = ?",
		"the latest row's resource decides")
	require.Equal(t, 3, strings.Count(openCountsByResource, "?"), "the resource id binds three times")
	require.NotContains(t, openCountsByResource, "FINAL")
}
