package identity

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// workloadRoleRels derives the graph rels into an IAM role that carry the
// census's workload edges: each type's default rel and its reroutes. The
// census drops a human_identity source; the preset must drop it on the rel
// that can carry one (TestWorkloadPresetMatchesTheCensus).
func workloadRoleRels(t *testing.T) []string {
	t.Helper()
	byType := map[string]graphschema.EdgeType{}
	for _, e := range graphschema.EdgeTypes {
		byType[e.Type] = e
	}
	seen := map[string]bool{}
	for _, typ := range WorkloadRoleEdgeTypes {
		e, ok := byType[typ]
		require.Truef(t, ok, "%s is not a registered edge type", typ)
		for _, name := range append([]string{e.Rel}, e.Reroutes...) {
			r, ok := graphschema.RelByName(name)
			require.Truef(t, ok, "%s is not a registered rel", name)
			if r.To != graphschema.NodeIamRole {
				continue
			}
			seen[name] = true
		}
	}
	out := make([]string, 0, len(seen))
	for r := range seen {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// The Identity page's "Workload identities" preset and the census's workload
// count are one definition: a role the page draws as a workload is one the
// census counts, and the reverse. The EC2 instance-profile (HasRole) roles
// were drawn by the page and missing from the census.
func TestWorkloadPresetMatchesTheCensus(t *testing.T) {
	src, err := os.ReadFile("../../../frontend/src/routes/Identity.tsx")
	require.NoError(t, err)
	block := regexp.MustCompile("(?s)id: \"workloads\",.*?cypher: `(.*?)`").FindSubmatch(src)
	require.NotNil(t, block, "the workloads preset's cypher")
	rels := map[string]bool{}
	for _, m := range regexp.MustCompile(`\[\w+:([A-Za-z0-9|]+)\]->\(\w+:IamRole\)`).FindAllSubmatch(block[1], -1) {
		for _, r := range strings.Split(string(m[1]), "|") {
			rels[r] = true
		}
	}
	got := make([]string, 0, len(rels))
	for r := range rels {
		got = append(got, r)
	}
	sort.Strings(got)
	require.Equal(t, workloadRoleRels(t), got)
	require.Contains(t, got, "HasRole")

	// The census counts an Asset-labelled federation (a GitHub workflow) and
	// drops a person's: the preset's FederatedAccessAsset statement says the
	// same.
	stmt := regexp.MustCompile(`(?s)MATCH \(w:Asset\)-\[r:FederatedAccessAsset\]->\(role:IamRole\)\s*\n(WHERE [^\n]*)`).FindSubmatch(block[1])
	require.NotNil(t, stmt, "the FederatedAccessAsset statement")
	require.Equal(t, "WHERE w.type <> '"+workloadHumanSourceType+"'", string(stmt[1]))
}
