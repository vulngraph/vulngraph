package ciem

import (
	"regexp"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Escalation verdicts on a detected path (PrivescFinding.Escalation).
//
// A refuted assume-chain path raises no finding at all (refuteAssumeChains):
// every principal it can reach was read, sits in the holder's own account,
// cannot escalate on its own, and grants nothing the holder lacks (or, for
// sts:AssumeRole, refuses the holder). Anything less is unknown, and the
// detail names what was not measured. Resource-based policies naming a target
// are not read here, as they are not for any CIEM tier.
const (
	// EscalationProven: the path reaches authority the principal does not hold.
	EscalationProven = "proven"
	// EscalationUnknown: an assume-chain path that reaches no principal known
	// to be more privileged. It is still a path; how far it goes is unmeasured.
	EscalationUnknown = "unknown"
)

// assumeChainRules are the techniques whose only gain is authority an existing
// principal already holds, reached by becoming that principal: sts:AssumeRole
// into it (aws-privesc-15), or rewriting its trust policy and then assuming it
// (aws-privesc-16). Such a path is proven when a principal it reaches is known
// to be of a higher tier and, for sts:AssumeRole, its trust admits the holder;
// every other technique writes or mints authority of its own and is proven by
// construction. A path whose grant holds only under a Condition
// (PrivescResult.ConditionGated) is never proven, of either kind.
//
// GCP/Azure impersonation rules are not listed: their collectors carry no
// per-binding resource scope, so a target could never be named.
var assumeChainRules = map[string]string{
	"aws-privesc-15": "sts:AssumeRole",
	"aws-privesc-16": "iam:UpdateAssumeRolePolicy",
}

// needsTrust marks the assume-chain rules whose target must itself admit the
// holder. A trust-policy rewrite needs no consent from the target.
var needsTrust = map[string]bool{"aws-privesc-15": true}

// TrustGatedRule reports a rule whose escalation needs the target's trust to
// admit the holder: only an edge stored under such a rule is undone by a
// trust policy that refuses the holder (AnalysisResult.Refused).
func TrustGatedRule(ruleID string) bool { return needsTrust[ruleID] }

// roleReuseRules are the techniques that act as a role some existing resource
// already holds (a CloudFormation stack's service role), with no PassRole and
// no named target. Which stacks exist, and what their roles grant, is not
// collected, so such a path is always an unknown escalation, never proven and
// never dropped.
var roleReuseRules = map[string]string{
	"aws-privesc-29": "it acts as the service role of whatever stack it updates; the account's stacks and their roles are not collected, so what that role grants is unmeasured",
	"aws-privesc-30": "it acts as the service role of whatever stack its change set targets; the account's stacks and their roles are not collected, so what that role grants is unmeasured",
}

// identityTarget is a technique that grants authority to an IAM user or group
// rather than to the holder. A user holds it by construction; a role never
// signs in as a user and is never a group member, so for a role the authority
// reaches it only through a user it can take over: for a user technique, one
// the technique can reach (target), and for a group technique, any user it can
// then add to a group the technique reaches.
type identityTarget struct {
	group    bool
	target   string   // the action whose resource is the user or group granted
	takeover []string // the actions that hand the holder a user's credentials
}

// userTakeover are the actions that hand the holder an existing user's
// credentials. A user the holder just created has no login profile to update.
var (
	userTakeover    = []string{"iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"}
	newUserTakeover = []string{"iam:CreateAccessKey", "iam:CreateLoginProfile"}
)

var identityTargetRules = map[string]identityTarget{
	"aws-privesc-03": {target: "iam:AttachUserPolicy", takeover: userTakeover},
	"aws-privesc-05": {target: "iam:PutUserPolicy", takeover: userTakeover},
	"aws-privesc-20": {target: "iam:AttachUserPolicy", takeover: newUserTakeover},
	"aws-privesc-21": {group: true, target: "iam:AttachGroupPolicy", takeover: userTakeover},
	"aws-privesc-22": {group: true, target: "iam:PutGroupPolicy", takeover: userTakeover},
	"aws-privesc-23": {group: true, target: "iam:AddUserToGroup", takeover: userTakeover},
}

const (
	roleUserTargetUnproven  = "a role never acts as an IAM user, and this one holds no unconditional iam:CreateAccessKey, iam:CreateLoginProfile or iam:UpdateLoginProfile on a user this technique reaches, so the authority it grants a user is not shown to reach the role"
	roleGroupTargetUnproven = "a role is never a group member, and this one cannot both take over an IAM user (an unconditional iam:CreateAccessKey, iam:CreateLoginProfile or iam:UpdateLoginProfile) and add it (an unconditional iam:AddUserToGroup) to a group this technique reaches, so the authority it grants a group is not shown to reach the role"
)

// roleIdentityTargetUnproven returns why a user- or group-target technique on
// a role principal is not a proven escalation, or "" when it is (or the rule
// or principal is not of that shape). A takeover grant counts only where its
// resource scope overlaps the technique's target and no Condition gates it:
// an unevaluated Condition may make the takeover impossible.
func roleIdentityTargetUnproven(ruleID, principalType string, perms []EffectivePermission) string {
	rule, ok := identityTargetRules[ruleID]
	if !ok || principalType != "iam_role" {
		return ""
	}
	targets := AllowedResourceScopes(perms, rule.target)
	reaches := func(action string, within []string) bool {
		return slices.ContainsFunc(provenGrants(perms, action), func(g EffectivePermission) bool {
			if within == nil {
				return !denyOverlaps(perms, action, g.Grant, g.Resource)
			}
			return slices.ContainsFunc(within, func(t string) bool {
				return patternsIntersect(g.Resource, t, true) && !denyOverlaps(perms, action, g.Grant, g.Resource, t)
			})
		})
	}
	if !rule.group {
		if !slices.ContainsFunc(rule.takeover, func(a string) bool { return reaches(a, targets) }) {
			return roleUserTargetUnproven
		}
		return ""
	}
	if !slices.ContainsFunc(rule.takeover, func(a string) bool { return reaches(a, nil) }) || !reaches("iam:AddUserToGroup", targets) {
		return roleGroupTargetUnproven
	}
	return ""
}

// provenGrants are the Allows of action that prove it: no Condition gates
// them, and they are not Approximate (an unevaluated policy restriction, or a
// Condition-gated Deny that may block them, so the grant is unknown, not
// held). Resource "" is normalised to "*".
func provenGrants(perms []EffectivePermission, action string) []EffectivePermission {
	var out []EffectivePermission
	for _, p := range perms {
		if p.Effect != EffectAllow || p.Approximate || len(p.Conditions) > 0 || !p.MatchesAction(action) {
			continue
		}
		if p.Resource == "" {
			p.Resource = "*"
		}
		out = append(out, p)
	}
	return out
}

// denyOverlaps reports whether a Deny of action, within grant, may cover part
// of every given scope. A Deny need not cover a takeover scope whole to stop
// the takeover on the user a technique reaches: any overlap leaves it unknown.
// A Deny written with NotResource is taken to overlap.
func denyOverlaps(perms []EffectivePermission, action, grant string, scopes ...string) bool {
	return slices.ContainsFunc(perms, func(d EffectivePermission) bool {
		if d.Effect != EffectDeny || !d.MatchesAction(action) || (d.Grant != "" && d.Grant != grant) {
			return false
		}
		if len(d.NotResources) > 0 || d.Resource == "" {
			return true
		}
		return !slices.ContainsFunc(scopes, func(s string) bool { return !patternsIntersect(d.Resource, s, true) })
	})
}

// Escalation proof details, per rule shape.
type proofWording struct{ proven, unknown string }

var proofDetails = map[string]proofWording{
	"aws-privesc-15": {
		proven:  "a role this principal can assume holds higher privilege",
		unknown: "no role this principal can assume is known to hold higher privilege; what the roles it can assume grant was not fully measured",
	},
	"aws-privesc-16": {
		proven:  "a role whose trust policy this principal can rewrite holds higher privilege",
		unknown: "no role whose trust policy this principal can rewrite is known to hold higher privilege; what those roles grant was not fully measured",
	},
}

// pendingProof is an assume-chain finding whose verdict waits for every
// principal's tier, and possibly for principals other connectors read.
type pendingProof struct {
	finding       int
	rule          string
	source        string
	sourceAccount string
	sourceTier    privilegeTier
	sourcePerms   []EffectivePermission
	targets       []string // the principals the path is known to reach
	// open are the grant scopes that reach principals nobody can enumerate:
	// a policy variable, or a pattern over accounts this sweep does not hold.
	open []string
	// gated is the path's PrivescResult.ConditionGated: non-empty, it is
	// never proven, whatever its targets hold.
	gated []string
}

// proofIndex answers target tiers from one sweep's analysis.
type proofIndex struct {
	byID  map[string]asset.Asset
	roles []asset.Asset
	tiers map[string]privilegeTier
	// perms are each evaluated principal's effective permissions.
	perms map[string][]EffectivePermission
	// roleAccounts are the accounts whose roles this sweep listed in full
	// (MetaAWSRoleListingComplete): a pattern confined to one of them reaches
	// only roles enumerated here. Roles present without that signal say
	// nothing about the roles absent.
	roleAccounts map[string]bool
	// escalates marks principals with a detected path of their own: a chain
	// can continue through them.
	escalates map[string]bool
	// identityAdmin marks principals whose own identity policies already grant
	// everything: a chain inside their account is moot.
	identityAdmin map[string]bool
	// external are principals outside the sweep that another connector
	// read recently, in a sync that completed (AnalyzeIAMAssetsWith): their
	// read trust policy refutes an sts:AssumeRole target as one in the sweep
	// does (trustRefuses).
	external map[string]asset.Asset
	// externalStale says, for a stored principal whose trust policy was read
	// but cannot refute, why (ExternalReads.refutationGap).
	externalStale map[string]string
	// trust caches parsed trust policies by document (trustOf).
	trust map[string]trustAdmission
}

func newProofIndex(assets []asset.Asset, tiers map[string]privilegeTier, perms map[string][]EffectivePermission) *proofIndex {
	idx := &proofIndex{byID: map[string]asset.Asset{}, tiers: tiers, perms: perms,
		roleAccounts: map[string]bool{}, escalates: map[string]bool{}, identityAdmin: map[string]bool{},
		external: map[string]asset.Asset{}, externalStale: map[string]string{}, trust: map[string]trustAdmission{}}
	for _, a := range assets {
		if isIAMAsset(a.Type) {
			idx.byID[a.ID] = a
		}
		if a.Type == "iam_role" {
			idx.roles = append(idx.roles, a)
			if a.AccountID != "" && a.Metadata[MetaAWSRoleListingComplete] == "true" {
				idx.roleAccounts[a.AccountID] = true
			}
		}
	}
	return idx
}

// higher reports whether target (in this sweep) is known to be of a higher
// tier than the holder and, where the rule needs it, admits the holder.
func (idx *proofIndex) higher(pp pendingProof, target asset.Asset) bool {
	tier, evaluated := idx.tiers[target.ID]
	return evaluated && tier > pp.sourceTier && idx.admitsFor(pp, target)
}

func (idx *proofIndex) admitsFor(pp pendingProof, target asset.Asset) bool {
	return !needsTrust[pp.rule] || idx.trustOf(target).admits(pp.source) == admissionGranted
}

// Trust admission of a holder by a role's trust policy.
type admission int

const (
	admissionUnknown admission = iota // unread, Condition-gated, or a form this does not decide
	admissionGranted                  // an unconditional Allow admits the holder
	admissionRefused                  // the read trust policy admits the holder by no path
)

// decidablePrincipal matches the AWS principal forms trustAdmits can decide:
// an account (root ARN or bare id), an IAM role or user ARN, or "*". An
// assumed-role session, a service-qualified or otherwise unrecognised form is
// not decided.
var decidablePrincipal = regexp.MustCompile(`^(\*|[0-9]{12}|arn:aws[a-z-]*:iam::[0-9]{12}:(root|role/.+|user/.+))$`)

// trustAdmits reports whether role's trust policy lets principalARN assume it
// with sts:AssumeRole: by naming it, by a public "*" principal, or by
// delegating to its account. A Condition (ExternalId, MFA, SourceArn,
// PrincipalOrgID, ...) is not evaluated against the holder, so a path it gates
// is unknown. So is any trust this cannot fully decide (a NotPrincipal, an
// assumed-role session principal, an unrecognised form): it is never refused.
func trustAdmits(role asset.Asset, principalARN string) admission {
	return parseTrustAdmission(role.Metadata["trust_policy"]).admits(principalARN)
}

// trustAdmission is a trust policy parsed once for trustAdmits. An assume
// chain asks it once per (holder, target) pair, and a holder granted
// sts:AssumeRole on "*" reaches every role of its account: decoding the JSON
// on each ask made the analysis of one large account take hours.
type trustAdmission struct {
	read bool
	// undecided is set by what makes any refusal unknown whoever asks: a
	// NotPrincipal statement, or a principal form decidablePrincipal rejects.
	undecided   bool
	named       []string // EvaluateTrustPolicy's AWSPrincipals
	public      bool     // EvaluateTrustPolicy's PublicEntry
	paths       []trustAssumePath
	delegations []AccountDelegation
}

// trustAssumePath is one Allow assumption path for sts:AssumeRole.
type trustAssumePath struct {
	principals  []string
	wildcard    bool
	conditional bool
}

func parseTrustAdmission(doc string) trustAdmission {
	statements := parseTrustStatements(doc)
	if len(statements) == 0 {
		return trustAdmission{}
	}
	eval := EvaluateTrustPolicy(doc)
	t := trustAdmission{read: true, named: eval.AWSPrincipals, public: eval.PublicEntry, delegations: AccountDelegations(doc)}
	for _, st := range statements {
		if len(st.NotPrincipal) > 0 {
			t.undecided = true
			continue
		}
		for _, path := range st.assumptionPaths() {
			if !strings.EqualFold(path.Effect, "Allow") || !path.matchesAction("sts:AssumeRole") {
				continue
			}
			principals := path.awsPrincipals()
			if slices.ContainsFunc(principals, func(p string) bool { return !decidablePrincipal.MatchString(p) }) {
				t.undecided = true
			}
			t.paths = append(t.paths, trustAssumePath{principals: principals, wildcard: path.principalHasWildcard(), conditional: len(path.conditions()) > 0})
		}
	}
	return t
}

func (t trustAdmission) admits(principalARN string) admission {
	if !t.read {
		return admissionUnknown
	}
	named := slices.Contains(t.named, principalARN)
	undecided := t.undecided
	for _, path := range t.paths {
		names := named && slices.Contains(path.principals, principalARN)
		if !names && !path.wildcard {
			continue
		}
		if path.conditional || !t.public && !named {
			undecided = true
			continue
		}
		return admissionGranted
	}
	for _, d := range t.delegations {
		switch {
		case !d.Admits(principalARN):
		case d.Conditional:
			undecided = true
		default:
			return admissionGranted
		}
	}
	if undecided {
		return admissionUnknown
	}
	return admissionRefused
}

// trustOf is role's parsed trust policy, parsed on first use and keyed by the
// document, so a stored row and a swept row of one ID never share an answer.
// The analysis runs on one goroutine, so the cache takes no lock.
func (idx *proofIndex) trustOf(role asset.Asset) trustAdmission {
	doc := role.Metadata["trust_policy"]
	t, ok := idx.trust[doc]
	if !ok {
		t = parseTrustAdmission(doc)
		idx.trust[doc] = t
	}
	return t
}

// reached returns the principals a path's grant is known to reach: every
// concrete principal ARN it names, plus every role in the sweep a wildcard or
// pattern scope covers. A scope with a policy variable (${aws:username}, …)
// resolves only at request time and reaches nothing decidable; it, and a
// pattern that also covers accounts whose roles the sweep does not hold, are
// returned as open.
func (idx *proofIndex) reached(rule, source string, perms []EffectivePermission) (targets, open []string) {
	action := assumeChainRules[rule]
	seen := map[string]bool{}
	patterns := false
	for _, scope := range AllowedResourceScopes(perms, action) {
		switch {
		case strings.Contains(scope, "${"):
			// Resolves only at request time: not a target, and not a pattern
			// over the sweep's roles either.
			open = append(open, scope)
		case isConcretePrincipalARN(scope):
			if !seen[scope] {
				seen[scope] = true
				targets = append(targets, scope)
			}
		default:
			patterns = true
			if !idx.roleAccounts[scopeAccount(scope)] {
				open = append(open, scope)
			}
		}
	}
	if patterns {
		for _, role := range idx.roles {
			if role.ID == source || seen[role.ID] || !allowedOnResource(perms, action, role.ID) {
				continue
			}
			seen[role.ID] = true
			targets = append(targets, role.ID)
		}
	}
	return targets, open
}

// allowedOnResource reports whether action is allowed on arn by some Allow
// whose resource carries no policy variable and that no Deny of the same grant
// (or an account-wide one) covers there.
func allowedOnResource(perms []EffectivePermission, action, arn string) bool {
	for _, p := range perms {
		if p.Effect != EffectAllow || strings.Contains(p.Resource, "${") || !p.MatchesAction(action) || !p.CoversResource(arn) {
			continue
		}
		if !slices.ContainsFunc(perms, func(d EffectivePermission) bool {
			return d.Effect == EffectDeny && (d.Grant == p.Grant || d.Grant == "") && d.MatchesAction(action) && d.CoversResource(arn)
		}) {
			return true
		}
	}
	return false
}

// verdict decides a pending proof. external answers targets outside the sweep
// from what another connector already read (nil: none available).
func (pp pendingProof) verdict(idx *proofIndex, external func(pendingProof, string) bool) (string, string) {
	if len(pp.gated) > 0 {
		return EscalationUnknown, conditionGatedEscalation(pp.gated)
	}
	words := proofDetails[pp.rule]
	for _, t := range pp.targets {
		a, inSweep := idx.byID[t]
		if inSweep && idx.higher(pp, a) || !inSweep && external != nil && external(pp, t) {
			return EscalationProven, words.proven
		}
	}
	return EscalationUnknown, words.unknown + "; not measured: " + strings.Join(pp.gaps(idx), "; ")
}

// ExternalTargetIDs are the principals an undecided assume-chain finding
// reaches outside this sweep. The caller looks them up in what other
// connectors already read and hands them to ResolveExternalTargets.
func (r *AnalysisResult) ExternalTargetIDs() []string {
	seen := map[string]bool{}
	var ids []string
	for _, pp := range r.pending {
		if r.Findings[pp.finding].Escalation != EscalationUnknown {
			continue
		}
		for _, t := range pp.targets {
			if _, inSweep := r.proof.byID[t]; !inSweep && !seen[t] {
				seen[t] = true
				ids = append(ids, t)
			}
		}
	}
	return ids
}

// externalTargetsUnreadDetail is the escalation detail of an assume-chain
// finding whose targets in other accounts could not be read this sweep.
const externalTargetsUnreadDetail = "the roles it reaches in other accounts could not be read this sweep, so whether it escalates is unmeasured"

// ExternalTargetsUnread records that the read of the external targets
// (ExternalTargetIDs) failed: each finding that needed them says so
// (TargetUnread, EscalationDetail), and is not weighed as an unproven
// escalation, whose class and score cap rest on targets that were read.
func (r *AnalysisResult) ExternalTargetsUnread() {
	for _, pp := range r.pending {
		f := &r.Findings[pp.finding]
		if f.Escalation != EscalationUnknown {
			continue
		}
		for _, t := range pp.targets {
			if _, inSweep := r.proof.byID[t]; !inSweep {
				f.TargetUnread, f.EscalationDetail = true, externalTargetsUnreadDetail
				break
			}
		}
	}
	r.rescoreUnproven()
}

// ResolveExternalTargets re-decides the undecided assume-chain findings with
// principals another connector already read and graded (Graded): an admin or
// can_escalate_to_admin grade proves, when the target's trust admits the
// holder (or the rule needs no trust). Anything else stays unknown.
func (r *AnalysisResult) ResolveExternalTargets(stored []asset.Asset) {
	byID := map[string]asset.Asset{}
	for _, a := range stored {
		if isIAMAsset(a.Type) && Graded(a) {
			byID[a.ID] = a
		}
	}
	external := func(pp pendingProof, id string) bool {
		a, ok := byID[id]
		if !ok || pp.sourceTier >= tierAdmin {
			return false
		}
		switch a.Metadata[MetaPrivilegeTier] {
		case TierAdmin, TierCanEscalateToAdmin:
			return r.proof.admitsFor(pp, a)
		}
		return false
	}
	for _, pp := range r.pending {
		f := &r.Findings[pp.finding]
		if f.Escalation != EscalationUnknown {
			continue
		}
		f.Escalation, f.EscalationDetail = pp.verdict(r.proof, external)
	}
	r.rescoreUnproven()
}
