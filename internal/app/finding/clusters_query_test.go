package finding

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A cluster is one check from one source: an IaC declaration of a check never
// counts among the live instances of it, so a cluster's instance count is the
// live count every other surface shows. Resources are counted exactly.
func TestClustersQuery_GroupsBySourceAndCheck(t *testing.T) {
	for name, f := range map[string]Filter{
		"unfiltered (full-table read)": {},
		"filtered (argMax read)":       {Source: "cspm"},
	} {
		t.Run(name, func(t *testing.T) {
			q, _ := clustersQuery(f)
			// One spacing for both query forms: single spaces, none after a comma.
			compact := strings.ReplaceAll(strings.Join(strings.Fields(q), " "), ", ", ",")
			require.Contains(t, compact, "GROUP BY source,check_id", q)
			require.NotContains(t, compact, "any(source)")
			require.NotContains(t, compact, "uniq(resource_id)")
		})
	}
}
