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
//     stays in graph_edges and is not loaded into the graph; the trust shows as
//     the role's trust_entry / trust_principals metadata. It is not expanded to
//     the principals of that account that hold sts:AssumeRole on the role:
//     that needs every principal's effective permissions (making this rule
//     two-sided on partial runs) and a bound on admin × role fan-out.
type IAMCanAssume struct{}

func (IAMCanAssume) Name() string { return "can_assume" }

func (IAMCanAssume) InterestedIn() []string {
	return []string{"iam_role", "iam_user"}
}

func (r IAMCanAssume) Correlate(g Graph) []asset.Edge { return slices.Collect(r.Edges(g)) }

func (IAMCanAssume) Edges(g Graph) iter.Seq[asset.Edge] {
	return func(yield func(asset.Edge) bool) {

		for _, role := range g.IAMRoles() {
			// Single-sided: every emitted edge derives entirely from role's OWN
			// trust document (principalARN is a raw string extracted from it, never
			// looked up elsewhere in g), so an unchanged role produces the same
			// edges it already has. Safe to skip on a partial run regardless of
			// which OTHER iam_role/iam_user triggered this rule to activate — see
			// IAMEffectivePermissions for the cost this avoids.
			if !g.NeedsRecompute(role.ID) {
				continue
			}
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
