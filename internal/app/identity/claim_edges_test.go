package identity

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// A role is "in use" when a workload runs as it. An annotation the role's
// trust policy refuses (a claim edge) is not that: a ServiceAccount in `dev`
// annotated with a prod-admin role that admits only `prod:admin` must not make
// the role read as assumed by a workload, nor as referenced-but-uncollected.
func TestWorkloadRoleQueriesIgnoreRefusedClaims(t *testing.T) {
	var claims []string
	for _, e := range graphschema.EdgeTypes {
		if e.Claim {
			claims = append(claims, e.Type)
		}
	}
	require.Contains(t, claims, "claims_identity")
	for _, q := range []string{identityWorkloadRoles, identityRolesReferencedNotCollected} {
		require.Contains(t, q, "edge_type IN ('executes_as', 'has_role', 'federated_access')")
		for _, claim := range claims {
			require.NotContains(t, q, claim)
		}
	}
}
