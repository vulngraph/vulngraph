package reason

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

func TestParseCypherReply(t *testing.T) {
	const q = "MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole)\nRETURN r, e, t LIMIT 50"
	for _, tc := range []struct {
		name, reply string
		want        explore.CypherTranslation
	}{
		{"full envelope",
			"INTERPRETATION: roles that can escalate to another role\nNOT_APPLIED: admin | no admin property on IamRole\nCYPHER:\n" + q,
			explore.CypherTranslation{Cypher: q, Interpretation: "roles that can escalate to another role",
				NotApplied: []explore.UnappliedTerm{{Term: "admin", Reason: "no admin property on IamRole"}}}},
		{"nothing unapplied", "INTERPRETATION: x\nCYPHER:\n" + q,
			explore.CypherTranslation{Cypher: q, Interpretation: "x"}},
		{"several unapplied, one without a reason", "INTERPRETATION: x\nNOT_APPLIED: admin | none\nNOT_APPLIED: production\nCYPHER:\n" + q,
			explore.CypherTranslation{Cypher: q, Interpretation: "x",
				NotApplied: []explore.UnappliedTerm{{Term: "admin", Reason: "none"}, {Term: "production"}}}},
		{"an empty term is dropped", "NOT_APPLIED:  | why\nCYPHER:\n" + q,
			explore.CypherTranslation{Cypher: q}},
		{"query on the marker line", "INTERPRETATION: x\nCYPHER: " + q,
			explore.CypherTranslation{Cypher: q, Interpretation: "x"}},
		{"fenced query inside the envelope", "INTERPRETATION: x\nCYPHER:\n```cypher\n" + q + "\n```",
			explore.CypherTranslation{Cypher: q, Interpretation: "x"}},
		{"bare query: no interpretation is unknown, not invented", q,
			explore.CypherTranslation{Cypher: q}},
		{"bare fenced query", "```cypher\n" + q + "\n```",
			explore.CypherTranslation{Cypher: q}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, parseCypherReply(tc.reply))
		})
	}
}

// The prompt's admin rule states facts about the registry: IamRole carries
// exactly the is_admin/admin_known pair the rule names, and no loaded IamRole
// edge records admin. If either changes, the rule (and the deterministic admin
// check in explore) must be revisited, so this fails.
func TestCypherPromptAdminRuleMatchesTheSchema(t *testing.T) {
	require.Contains(t, cypherSystemPrompt, "admin where admin_known = 1 AND is_admin = 1")
	require.Contains(t, cypherSystemPrompt, "admin_unless_scp = 1 (only beside admin_known = 0)")
	require.Contains(t, cypherSystemPrompt, "admin unconfirmed, NEVER admin")
	role, ok := graphschema.NodeLabelByName(graphschema.NodeIamRole)
	require.True(t, ok)
	var adminProps []string
	for _, p := range role.Props {
		if strings.Contains(strings.ToLower(p.Name), "admin") {
			adminProps = append(adminProps, p.Name)
		}
	}
	require.ElementsMatch(t, []string{"is_admin", "admin_known", "admin_unless_scp"}, adminProps, "IamRole's admin properties changed: teach the prompt the new ones")
	for _, r := range graphschema.LoadedRels() {
		if r.From == graphschema.NodeIamRole || r.To == graphschema.NodeIamRole {
			require.NotContains(t, strings.ToLower(r.Name), "admin", "a loaded IamRole edge now records admin: teach the prompt to use it")
		}
	}
	ps, ok := graphschema.NodeLabelByName(graphschema.NodeSSOPermSet)
	require.True(t, ok)
	require.True(t, slices.ContainsFunc(ps.Props, func(p graphschema.Prop) bool { return p.Name == "grants_admin" }))
	require.True(t, slices.ContainsFunc(graphschema.LoadedRels(), func(r graphschema.Rel) bool { return r.Name == "GrantsAdmin" }))
}
