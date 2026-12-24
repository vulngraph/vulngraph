package explore

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// Every evidence identifier is one the query language has: a property of a
// queryable node label or a loaded rel table from the graphschema registry, or
// the internet sentinel.
func TestFilterEvidenceIsTheSchemasOwn(t *testing.T) {
	props := map[string]bool{}
	for _, l := range graphschema.QueryableNodeLabels() {
		n, ok := graphschema.NodeLabelByName(l)
		require.True(t, ok)
		for _, p := range n.Props {
			props[p.Name] = true
		}
	}
	loaded := map[string]bool{}
	for _, r := range graphschema.LoadedRels() {
		loaded[r.Name] = true
	}
	for _, f := range queryFilters {
		for _, entry := range f.evidence {
			for _, e := range strings.Fields(entry) {
				worldOpen := slices.Contains(graphschema.WorldOpenExposureVias, strings.Trim(e, "'"))
				require.Truef(t, props[e] || loaded[e] || e == "'internet'" || worldOpen, "%s evidence %q is neither a queryable property, a loaded rel nor a world-open via", f.name, e)
			}
		}
	}
}

// Admin is reported unapplied unless the query filters on an admin signal the
// graph holds: a permission set's grants_admin or GrantsAdmin, or an IAM
// role's is_admin read with admin_known. A risk score is not admin, and
// is_admin alone reads an unknown principal as not admin.
func TestUnappliedFilters_Admin(t *testing.T) {
	for _, tc := range []struct {
		name, question, query string
		want                  []string
	}{
		{"role escalation to admin", "which IAM roles can escalate to admin",
			"MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole) RETURN r,e,t ORDER BY t.score DESC LIMIT 50", []string{"admin"}},
		{"a score is not admin", "administrator roles",
			"MATCH (r:IamRole) WHERE r.score >= 80 RETURN r", []string{"admin"}},
		{"permission sets that grant admin", "which SSO groups grant admin",
			"MATCH (g:`Group`)-[:AssignedTo]->(ps:PermissionSet) MATCH (ps)-[:GrantsAdmin]->(a:CloudAccount) RETURN g, ps, a", nil},
		{"the admin flag", "admin permission sets",
			"MATCH (ps:PermissionSet) WHERE ps.grants_admin = 1 RETURN ps", nil},
		{"admin only returned filters nothing", "admin permission sets",
			"MATCH (ps:PermissionSet) RETURN ps, ps.grants_admin", []string{"admin"}},
		{"no admin in the question", "roles that can escalate",
			"MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole) RETURN r", nil},
		{"is_admin with its known flag", "which IAM roles can escalate to admin",
			"MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole) WHERE t.admin_known = 1 AND t.is_admin = 1 RETURN r,e,t", nil},
		{"is_admin without its known flag", "which IAM roles can escalate to admin",
			"MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole) WHERE t.is_admin = 1 RETURN r,e,t", []string{"admin"}},
		{"the known flag only returned", "admin roles",
			"MATCH (r:IamRole) WHERE r.is_admin = 1 RETURN r, r.admin_known", []string{"admin"}},
		// admin_unless_scp is admin unconfirmed: it never applies admin.
		{"admin unless SCP is not admin", "which roles are admin",
			"MATCH (r:IamRole) WHERE r.admin_unless_scp = 1 RETURN r", []string{"admin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, f := range UnappliedFilters(tc.question, CypherFilterText(tc.query)) {
				got = append(got, f.Name)
			}
			require.Equal(t, tc.want, got)
		})
	}
}

// unmaskCypher never indexes past its table, whatever placeholder it meets.
func TestUnmaskCypher_OutOfRangePlaceholder(t *testing.T) {
	require.NotPanics(t, func() { unmaskCypher("a \x0199\x02 b", nil) })
	require.NotPanics(t, func() { unmaskCypher("\x0199999999999999999999999\x02", []string{"x"}) })
}
