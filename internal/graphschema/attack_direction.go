package graphschema

// AttackDirection is the direction an ATTACKER moves along an edge type —
// what a blast-radius walk ("if this node is compromised, what can the attacker
// reach?") follows. It is related to, but not the same as, DirectionFor, which
// is the direction RISK SCORE flows:
//
//   - DirBoth edges (connected_via_sg, …) are walked both ways.
//     For connected_via_sg that makes member→SG→member an UPPER BOUND, not a
//     claim of reachability: two members can talk only if an ingress rule on
//     the target's SG admits the source's (sg_allows_from), and a blast radius
//     shown to the person approving a change must not under-count.
//   - DirBoth identity-capability edges (attackForwardDespiteBoth: can_assume,
//     can_escalate_to) are walked src→dst only. Risk legitimately flows both
//     ways along them, but an attacker holding A gains B; holding B gains
//     nothing of A. Walking them backwards counted every sibling role that
//     merely assumes the same target as reachable from it.
//   - DirReverse edges whose destination is the ORIGIN of the danger are walked
//     dst→src: sg_allows_from records "src permits ingress FROM dst", so an
//     attacker on dst moves to src; exposed_to_internet points at the internet
//     sentinel, which is where the attacker comes from, not where they go.
//   - DirReverse edges of the capability/contents shape keep src→dst: risk
//     flows dst→src (a readable secret makes the role worth attacking), but a
//     compromised role still reaches the secret, not the other way round.
//   - A descriptor edge (attackDescriptorTypes: has_policy, allows_action) is
//     walked in neither direction: its destination is a policy document, which
//     describes what the principal may do rather than being an asset the
//     attacker reaches. What the policy grants is walked through the capability
//     edges themselves (can_assume, can_escalate_to, accesses_secret).
//   - A claim edge (IsClaimEdge) is walked in neither direction: the cloud
//     refuses it, so holding the source gets the attacker nothing.
//
// Both the graph engine walk (internal/app/graphstore) and the ClickHouse fallback
// (internal/app/asset) use this one classification, so the two paths agree.
// TestAttackDirectionClassifiesEveryReverseType fails when a new DirReverse
// type is added without being placed in one of the sets.
func AttackDirection(edgeType string) Direction {
	dir := DirectionFor(edgeType)
	switch {
	case dir == DirNone || IsClaimEdge(edgeType) || attackDescriptorTypes[edgeType] || attackInertTypes[edgeType]:
		return DirNone
	case attackReverseTypes[edgeType]:
		return DirReverse
	case dir == DirBoth && !attackForwardDespiteBoth[edgeType]:
		return DirBoth
	default:
		return DirForward
	}
}

// IsIdentityCapabilityEdge reports a principal→principal privilege edge — one
// principal can become, or escalate into, another (can_assume,
// can_escalate_to). Readers that single out privilege-escalation edges derive
// the set from here rather than spelling edge types.
func IsIdentityCapabilityEdge(edgeType string) bool {
	return attackForwardDespiteBoth[edgeType]
}

// DirNone marks evidence that carries no attack path or risk propagation.
const DirNone Direction = "none"

var (
	// attackInertTypes carry risk in the BFS but are not a step an attacker
	// takes. owns records who owns a resource (an account, or a person):
	// owning is not reaching, and following it would fan a walk out to every
	// resource in the account. Its rel is bfs_only for the same reason.
	// defined_in records the repository that declares a resource: holding a
	// bucket does not hand an attacker the repository that declares it.
	// github_workflow_call ends at a job's own declaration of the reusable
	// workflow it calls (a github_workflow_reference, a blast sink): one
	// workflow file's jobs named the same local file 80 times, and counting
	// the declarations as reached assets gave it the top blast band.
	attackInertTypes = map[string]bool{
		"owns":                 true,
		"defined_in":           true,
		"github_workflow_call": true,
	}
	attackReverseTypes = map[string]bool{
		"exposed_to_internet": true,
		"sg_allows_from":      true,
	}
	attackForwardDespiteReverse = map[string]bool{
		"accesses_secret": true,
		"injects_secret":  true,
		"protected_by":    true,
		"runs_package":    true,
		"runs_image":      true,
		"holds_secret":    true,
		"runs_container":  true,
		"depends_on":      true,
		"contains_data":   true,
	}
	attackDescriptorTypes = map[string]bool{
		"has_policy":    true,
		"allows_action": true,
	}
	attackForwardDespiteBoth = map[string]bool{
		"can_assume":      true,
		"can_escalate_to": true,
	}
)
