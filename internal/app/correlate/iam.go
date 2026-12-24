package correlate

import (
	"iter"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
)

// IAMCanAssume links principals to the roles they are trusted to assume, derived
// from each role's trust policy (AssumeRolePolicyDocument). For every concrete
// IAM principal ARN named in a role's trust policy, it emits a
// principal -[can_assume]-> role edge. This is the cross-principal relationship
// that blast-radius / enrichment BFS traverses to find escalation reach — the
// graph counterpart to the per-principal aws-privesc-* findings.
//
// Service principals (ec2.amazonaws.com) and federated/OIDC/SAML trusts are not
// emitted as edges (they have no principal node); only IAM user/role/root ARNs.
//
// Two trusts are NOT a traversable path here, and are carried elsewhere:
//
//   - Principal "*" names no node, so it has no edge. It is the role's
//     public_trust / trust_entry=public metadata and the
//     aws-iam-public-trust-policy finding.
//   - An account root ("arn:aws:iam::111122223333:root") gets an edge whose
//     source type is aws_account. No collector creates that node, so the edge
//     stays in graph_edges and is not loaded into the graph; it is kept as the
//     edge-level record of the delegation, which is all there is when the
//     account is not in inventory.
//
// An account root delegates to the account's own identity policies, so the
// traversable edges for it come from the principals of that account whose
// effective permissions (identity ∩ boundary ∩ SCP, explicit Deny retained)
// allow sts:AssumeRole on the role. Those carry basis=account_root_trust and:
//
//	confidence=high    the grant, its boundary and the account's SCPs were read
//	                   and nothing about it was approximated
//	confidence=medium  permissions_approximate=true (a Condition on the grant,
//	                   or an unread boundary or SCP) and/or
//	                   trust_condition=unevaluated (a Condition on the trust
//	                   statement, not evaluated per principal)
//
// A principal whose identity policies were not read gets no edge, and that is
// NOT evidence it cannot assume the role: an edge from every unread principal
// to every account-trusting role would be invented reach. The role's other
// edges of this kind then carry principals_complete=false. The list is capped
// per role (maxAccountTrustPrincipalsPerRole, principals_capped=true).
//
// Cost: each account's principals are evaluated once per Graph, O(principals
// × policy size); each account-trusting role then costs O(principals of that
// account holding any sts:AssumeRole grant).
type IAMCanAssume struct{}

func (IAMCanAssume) Name() string { return "can_assume" }

func (IAMCanAssume) InterestedIn() []string {
	// aws_scp_set is read through Graph.SCPPoliciesForAccount: an SCP caps the
	// sts:AssumeRole grant of every principal in its account.
	return []string{"iam_role", "iam_user", "aws_scp_set"}
}

func (r IAMCanAssume) Correlate(g Graph) []asset.Edge { return slices.Collect(r.Edges(g)) }

func (IAMCanAssume) Edges(g Graph) iter.Seq[asset.Edge] {
	return canAssumeEdges(g, newAccountTrustIndex(g))
}

// canAssumeEdges yields the edges of the roles in g, resolving their account
// delegations against accounts.
func canAssumeEdges(g Graph, accounts *accountTrustIndex) iter.Seq[asset.Edge] {
	return func(yield func(asset.Edge) bool) {
		for _, role := range g.IAMRoles() {
			// A named principal's edge derives entirely from the role's OWN trust
			// document, so an unchanged role keeps the ones it has. An account
			// delegation also reads the principals of that account, which change
			// independently, so the index decides that half itself.
			roleChanged := g.NeedsRecompute(role.ID)
			if roleChanged {
				for _, principalARN := range trustPrincipals(role) {
					if principalARN == role.ID {
						continue
					}
					if !yield(asset.Edge{
						SrcID: principalARN, SrcType: principalType(principalARN),
						DstID: role.ID, DstType: "iam_role",
						EdgeType: EdgeCanAssume,
						Properties: map[string]string{
							"origin": edgeOrigin,
							"rule":   "can_assume",
						},
					}) {
						return
					}
				}
			}
			for _, edge := range accounts.edges(role, roleChanged) {
				if !yield(edge) {
					return
				}
			}
		}
	}
}

// trustPolicies returns the policies that may hold the role's trust document.
// The collector publishes it under trust_policy because `policies` is omitted
// when the identity-policy read was incomplete; a role stored before that key
// existed carries its trust document only inside `policies`.
func trustPolicies(role asset.Asset) []struct{ Type, Document string } {
	if doc := role.Metadata["trust_policy"]; doc != "" {
		return []struct{ Type, Document string }{{Type: "trust", Document: doc}}
	}
	return decodePolicies(role.Metadata["policies"])
}

// trustPrincipals extracts the concrete IAM principal ARNs that may assume the
// role, from its trust policy.
//
// Delegates to ciem.EvaluateTrustPolicy — the shared, deny-aware trust evaluator
// the AWS collector also uses, rather than a second independent parser here.
// Because blast-radius and enrichment BFS traverse these edges, a phantom edge
// (e.g. one for a principal an explicit Deny has revoked) becomes a phantom
// attack path.
func trustPrincipals(role asset.Asset) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range trustPolicies(role) {
		if p.Type != "trust" || p.Document == "" {
			continue
		}
		for _, arn := range ciem.EvaluateTrustPolicy(p.Document).AWSPrincipals {
			if isIAMPrincipalARN(arn) && !seen[arn] {
				seen[arn] = true
				out = append(out, arn)
			}
		}
	}
	return out
}

// isIAMPrincipalARN reports whether s is a concrete IAM principal ARN (user,
// role, or account root) — the only trust principals that correspond to a graph
// node. Service names and federated providers are excluded.
func isIAMPrincipalARN(s string) bool {
	// Any partition: GovCloud (aws-us-gov) and China (aws-cn) trust principals
	// name graph nodes too.
	if !strings.HasPrefix(s, "arn:aws:iam::") && !strings.HasPrefix(s, "arn:aws-us-gov:iam::") && !strings.HasPrefix(s, "arn:aws-cn:iam::") {
		return false
	}
	return strings.Contains(s, ":role/") || strings.Contains(s, ":user/") || strings.HasSuffix(s, ":root")
}

func principalType(arn string) string {
	switch {
	case strings.Contains(arn, ":role/"):
		return "iam_role"
	case strings.Contains(arn, ":user/"):
		return "iam_user"
	default:
		return "aws_account"
	}
}
