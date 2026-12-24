package correlate

import (
	"cmp"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
)

const (
	// basisAccountRootTrust marks a can_assume edge derived from an account
	// delegation plus the principal's own sts:AssumeRole grant, as opposed to a
	// principal the trust policy names.
	basisAccountRootTrust = "account_root_trust"

	assumeRoleAction = "sts:assumerole"

	// How the principal's grant reaches the role, most specific first.
	grantScopeRole     = "role"     // a policy names the role's ARN
	grantScopePattern  = "pattern"  // a resource pattern short of "*"
	grantScopeWildcard = "wildcard" // resource "*"
)

var grantScopeRank = map[string]int{grantScopeRole: 0, grantScopePattern: 1, grantScopeWildcard: 2}

// maxAccountTrustPrincipalsPerRole caps the principals linked to one
// account-trusting role. Every principal holding sts:AssumeRole on "*" (each
// administrator, each SSO permission-set role) matches every such role in the
// account, so the edge count is admins × roles. An account rarely has more
// than a few dozen such principals, so 100 keeps real estates whole while
// bounding a 5,000-role organization at 500,000 edges; one path into the role
// is what reachability needs, and 100 principals are more than a person reads.
// Truncation keeps the most specific grants, then the lowest principal IDs,
// and every kept edge carries principals_capped=true.
const maxAccountTrustPrincipalsPerRole = 100

// assumeGrant is one principal's effective sts:AssumeRole permissions.
type assumeGrant struct {
	principal asset.Asset
	// perms are the entries matching sts:AssumeRole, Deny included.
	perms []ciem.EffectivePermission
}

// accountAssumeGrants are the sts:AssumeRole grants held in one account.
type accountAssumeGrants struct {
	grants []assumeGrant
	// unread: some principal's identity policies were not read, so the grants
	// are not the account's whole list.
	unread bool
}

// accountTrustIndex resolves account delegations against the principals of
// the delegated account. Each account is evaluated at most once per Graph,
// however many roles trust it.
type accountTrustIndex struct {
	g         Graph
	byAccount map[string][]asset.Asset
	evaluated map[string]accountAssumeGrants
	// recompute holds the accounts with a principal this run may have changed.
	recompute map[string]bool
}

func newAccountTrustIndex(g Graph) *accountTrustIndex {
	idx := &accountTrustIndex{
		g:         g,
		byAccount: map[string][]asset.Asset{},
		evaluated: map[string]accountAssumeGrants{},
		recompute: map[string]bool{},
	}
	for _, p := range g.PermissionPrincipals() {
		if (p.Type != "iam_role" && p.Type != "iam_user") || p.AccountID == "" {
			continue
		}
		idx.byAccount[p.AccountID] = append(idx.byAccount[p.AccountID], p)
		if g.NeedsPermissionRecompute(p) {
			idx.recompute[p.AccountID] = true
		}
	}
	return idx
}

func (idx *accountTrustIndex) account(accountID string) accountAssumeGrants {
	if acct, ok := idx.evaluated[accountID]; ok {
		return acct
	}
	var acct accountAssumeGrants
	scps := idx.g.SCPPoliciesForAccount(accountID)
	for _, p := range idx.byAccount[accountID] {
		grant, read := assumeGrantOf(p, scps)
		acct.unread = acct.unread || !read
		if grant != nil {
			acct.grants = append(acct.grants, *grant)
		}
	}
	idx.evaluated[accountID] = acct
	return acct
}

// assumeGrantOf evaluates one principal's sts:AssumeRole permissions under its
// account's SCPs. read is false when its identity policies, or a user's group
// policies, were not read; the grant is nil when what was read holds no Allow
// for the action. A user whose groups were not read keeps the grant its own
// policies give, and its account's edges still say principals_complete=false.
func assumeGrantOf(p asset.Asset, scps []collectedPolicy) (grant *assumeGrant, read bool) {
	policies, ok := principalPolicySet(p, scps)
	if !ok {
		return nil, false
	}
	perms, err := effectivePermissionsForCollectedPolicies(policies)
	if err != nil {
		return nil, false
	}
	var assume []ciem.EffectivePermission
	allowed := false
	for _, perm := range perms {
		if perm.MatchesAction(assumeRoleAction) {
			assume = append(assume, perm)
			allowed = allowed || perm.Effect == ciem.EffectAllow
		}
	}
	read = !groupPoliciesUnread(p)
	if !allowed {
		return nil, read
	}
	return &assumeGrant{principal: p, perms: assume}, read
}

// newEvaluatedAccountTrustIndex is an index whose accounts are evaluated as
// principals are added (addPrincipals), for a caller that never holds every
// principal at once. An account no principal was added for has no grants.
func newEvaluatedAccountTrustIndex() *accountTrustIndex {
	return &accountTrustIndex{evaluated: map[string]accountAssumeGrants{}, recompute: map[string]bool{}}
}

// addPrincipals evaluates the AWS principals of g into the index, keeping of
// each only its identity and sts:AssumeRole entries, which is all edges reads.
// charge is called with the bytes each kept entry retains, before it is kept.
func (idx *accountTrustIndex) addPrincipals(g Graph, charge func(int64) error) error {
	for _, p := range g.PermissionPrincipals() {
		if (p.Type != "iam_role" && p.Type != "iam_user") || p.AccountID == "" {
			continue
		}
		if g.NeedsPermissionRecompute(p) {
			idx.recompute[p.AccountID] = true
		}
		acct, exists := idx.evaluated[p.AccountID]
		if !exists {
			if err := charge(int64(len(p.AccountID) + 96)); err != nil {
				return err
			}
		}
		grant, read := assumeGrantOf(p, g.SCPPoliciesForAccount(p.AccountID))
		acct.unread = acct.unread || !read
		if grant != nil {
			grant.principal = asset.Asset{ID: p.ID, Type: p.Type, AccountID: p.AccountID}
			if err := charge(grant.retainedBytes()); err != nil {
				return err
			}
			acct.grants = append(acct.grants, *grant)
		}
		idx.evaluated[p.AccountID] = acct
	}
	return nil
}

// retainedBytes is a conservative logical charge for a kept grant.
func (gr assumeGrant) retainedBytes() int64 {
	n := 128 + len(gr.principal.ID) + len(gr.principal.Type) + len(gr.principal.AccountID)
	for _, p := range gr.perms {
		n += 160 + len(p.Action) + len(p.Resource) + len(p.Effect) + len(p.Grant)
		for _, v := range p.NotActions {
			n += 16 + len(v)
		}
		for _, v := range p.NotResources {
			n += 16 + len(v)
		}
	}
	return int64(n)
}

// reaches reports how the grant covers the role: the most specific scope
// among the Allows covering its ARN, and whether every one of them is
// approximate (a Condition, or a boundary or SCP that was not fully read).
func (gr assumeGrant) reaches(roleARN string) (scope string, approximate, ok bool) {
	if !allowedOnResource(gr.perms, assumeRoleAction, roleARN) {
		return "", false, false
	}
	approximate = true
	for _, p := range gr.perms {
		if p.Effect != ciem.EffectAllow || !p.CoversResource(roleARN) {
			continue
		}
		approximate = approximate && p.Approximate
		s := grantScopePattern
		switch p.Resource {
		case roleARN:
			s = grantScopeRole
		case "", "*":
			s = grantScopeWildcard
		}
		if scope == "" || grantScopeRank[s] < grantScopeRank[scope] {
			scope = s
		}
	}
	return scope, approximate, true
}

// accountTrustCandidate is one principal an account delegation admits to a role.
type accountTrustCandidate struct {
	principal      asset.Asset
	trustedAccount string
	scope          string
	approximate    bool
	// conditional: every delegation admitting the principal has a Condition.
	conditional bool
}

// edges returns the can_assume edges from the principals a role's account
// delegations admit. roleChanged false is a partial run that did not touch the
// role: only delegations to an account with a changed principal are resolved.
//
// A delegated account is resolved as a whole or not at all. The cap and the
// principals_complete marker depend on every principal of the account, so a
// role's edges are re-emitted together whenever either side changed.
func (idx *accountTrustIndex) edges(role asset.Asset, roleChanged bool) []asset.Edge {
	delegations := roleAccountDelegations(role)
	if len(delegations) == 0 {
		return nil
	}
	if !roleChanged && !slices.ContainsFunc(delegations, func(d ciem.AccountDelegation) bool { return idx.recompute[d.AccountID] }) {
		return nil
	}
	named := trustPrincipals(role)
	at := map[string]int{}
	var candidates []accountTrustCandidate
	unread := false
	for _, d := range delegations {
		acct := idx.account(d.AccountID)
		unread = unread || acct.unread
		for _, gr := range acct.grants {
			id := gr.principal.ID
			// A principal the policy names already has its edge.
			if id == role.ID || slices.Contains(named, id) || !d.Admits(id) {
				continue
			}
			scope, approximate, ok := gr.reaches(role.ID)
			if !ok {
				continue
			}
			if i, dup := at[id]; dup {
				candidates[i].conditional = candidates[i].conditional && d.Conditional
				continue
			}
			at[id] = len(candidates)
			candidates = append(candidates, accountTrustCandidate{
				principal: gr.principal, trustedAccount: d.AccountID, scope: scope,
				approximate: approximate, conditional: d.Conditional,
			})
		}
	}
	slices.SortFunc(candidates, func(a, b accountTrustCandidate) int {
		return cmp.Or(cmp.Compare(grantScopeRank[a.scope], grantScopeRank[b.scope]), cmp.Compare(a.principal.ID, b.principal.ID))
	})
	capped := len(candidates) > maxAccountTrustPrincipalsPerRole
	if capped {
		candidates = candidates[:maxAccountTrustPrincipalsPerRole]
	}
	edges := make([]asset.Edge, 0, len(candidates))
	for _, c := range candidates {
		props := map[string]string{
			"origin":          edgeOrigin,
			"rule":            "can_assume",
			"basis":           basisAccountRootTrust,
			"trusted_account": c.trustedAccount,
			"grant_scope":     c.scope,
			"confidence":      confidenceHigh,
		}
		if c.approximate {
			props["confidence"], props["permissions_approximate"] = confidenceMedium, "true"
		}
		if c.conditional {
			props["confidence"], props["trust_condition"] = confidenceMedium, "unevaluated"
		}
		if capped {
			props["principals_capped"] = "true"
		}
		if unread {
			props["principals_complete"] = "false"
		}
		edges = append(edges, asset.Edge{
			SrcID: c.principal.ID, SrcType: c.principal.Type,
			DstID: role.ID, DstType: "iam_role",
			EdgeType:   EdgeCanAssume,
			Properties: props,
		})
	}
	return edges
}

// roleAccountDelegations returns the account delegations of the role's trust
// policy.
func roleAccountDelegations(role asset.Asset) []ciem.AccountDelegation {
	var out []ciem.AccountDelegation
	for _, p := range trustPolicies(role) {
		if p.Type == "trust" && p.Document != "" {
			out = append(out, ciem.AccountDelegations(p.Document)...)
		}
	}
	return out
}
