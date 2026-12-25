package finding

import (
	"net/url"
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
			q, _ := clustersQuery(f, ClusterPage{})
			// One spacing for both query forms: single spaces, none after a comma.
			compact := strings.ReplaceAll(strings.ReplaceAll(strings.Join(strings.Fields(q), " "), ", ", ","), " = ", "=")
			require.Contains(t, compact, "GROUP BY source,check_id,granted_by", q,
				"a privilege-escalation check clusters per granting statement: one shared policy is one row")
			require.Contains(t, compact, "tags['"+GrantedByKey+"']")
			require.Contains(t, compact, "countIf(escalation='"+EscalationUnknown+"')", "proven and unknown escalations are counted apart")
			require.NotContains(t, compact, "any(source)")
			require.NotContains(t, compact, "uniq(resource_id)")
			require.Contains(t, q, topFindingIDExpr, "a score tie picks the same top finding on every read")
			require.Equal(t, 5, strings.Count(q, topInstanceKey), "the top finding and its title, severity, fix and band are one instance")
			require.NotContains(t, compact, ",score)", "argMax(_, score) picks an arbitrary instance on a score tie")
		})
	}
}

// ?limit= shortens the page and never lengthens it past clusterLimit; the
// limit and then the offset are the statement's last arguments in both query
// forms.
func TestClustersQuery_Limit(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    Filter
		want int
	}{
		{"default", Filter{}, clusterLimit},
		{"top few", Filter{Limit: 5}, 5},
		{"filtered top few", Filter{Source: "cspm", Limit: 5}, 5},
		{"at the cap", Filter{Limit: clusterLimit}, clusterLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, args := clustersQuery(tc.f, ClusterPage{Offset: 7})
			require.Equal(t, []any{tc.want, 7}, args[len(args)-2:])
		})
	}
}

func TestParseClusterFilter_Limit(t *testing.T) {
	for _, tc := range []struct {
		query   string
		want    int
		wantErr bool
	}{
		{"", 0, false},
		{"limit=5", 5, false},
		{"limit=500", 500, false},
		{"limit=0", 0, true},
		{"limit=501", 0, true},
		{"limit=x", 0, true},
	} {
		t.Run(tc.query, func(t *testing.T) {
			q, err := url.ParseQuery(tc.query)
			require.NoError(t, err)
			f, err := ParseClusterFilter(q)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, f.Limit)
		})
	}
}
