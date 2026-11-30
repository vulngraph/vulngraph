package correlate

import (
	"iter"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// HumanIdentityFederation links human identities (from Okta, Google, AWS
// Identity Center) to the cloud roles they can assume. This closes the "who is
// the human behind this compromised role?" question that no single collector
// can answer on its own.
//
// Edge emitted: human_identity -[federated_access]→ iam_role, when the
// human's email is an OIDC sub in the role's trust policy.
//
// There is deliberately no human → repo ownership edge: the only signal
// available is an email local-part equal to a repo's short name, which links
// alice@corp to every repo named "alice" in every org — evidence of nothing.
type HumanIdentityFederation struct{}

func (HumanIdentityFederation) Name() string { return "human_identity_federation" }

func (HumanIdentityFederation) InterestedIn() []string {
	return []string{"human_identity", "iam_role"}
}

func (r HumanIdentityFederation) Correlate(g Graph) []asset.Edge { return slices.Collect(r.Edges(g)) }

func (HumanIdentityFederation) Edges(g Graph) iter.Seq[asset.Edge] {
	return func(yield func(asset.Edge) bool) {
		if len(g.HumanIdentities()) == 0 {
			return
		}

		// When an IAM role's trust policy names an OIDC subject equal to a human's
		// email (email-based IdPs such as Okta/Google), link that human to the role.
		//
		// skipUnchanged only skips a role when human_identity did NOT change this
		// run: a partial that adds only a human can still match an existing,
		// untouched role's trust sub. Guarding it at all matters because
		// extractOIDCSubs is a full policy decode over every IAMRole() — running it
		// unconditionally on every partial touching iam_role/github_repo/human_identity
		// would repeat IAMEffectivePermissions' cost blowup on a large role set.
		skipUnchanged := g.OtherSideUnchanged("human_identity")
		for _, role := range g.IAMRoles() {
			if skipUnchanged && !g.NeedsRecompute(role.ID) {
				continue
			}
			subs := extractOIDCSubs(role)
			for _, sub := range subs {
				email := strings.ToLower(sub)
				if human, ok := g.HumanByEmail(email); ok {
					if !yield(asset.Edge{
						SrcID:    human.ID,
						SrcType:  "human_identity",
						DstID:    role.ID,
						DstType:  "iam_role",
						EdgeType: EdgeFederatedAccess,
						Properties: map[string]string{
							"origin":     edgeOrigin,
							"rule":       "human_identity_federation",
							"trust_type": "oidc_email",
							"subject":    sub,
						},
					}) {
						return
					}
				}
			}
		}

	}
}

// extractOIDCSubs returns the OIDC subject values a role's trust policy admits:
// the sub conditions of its Allow statements under a matching operator. A sub
// in a Deny, or under a negated operator, names who is kept out.
func extractOIDCSubs(role asset.Asset) []string {
	var subs []string
	for _, pol := range trustPolicies(role) {
		if pol.Type != "trust" && pol.Type != "" {
			continue
		}
		for _, stmt := range trustStatements(pol.Document) {
			if !strings.EqualFold(stmt.Effect, "Allow") {
				continue
			}
			required, _ := subConditions(stmt, func(string) bool { return true })
			for _, c := range required {
				subs = append(subs, c.values...)
			}
		}
	}
	return subs
}
