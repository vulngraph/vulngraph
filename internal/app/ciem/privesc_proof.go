package ciem

import (
	"slices"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Escalation verdicts on a detected path (PrivescFinding.Escalation).
const (
	// EscalationProven: the path reaches authority the principal does not hold.
	EscalationProven = "proven"
	// EscalationDisproven: the path reaches a known, complete set of principals,
	// each of whose permissions is provably a subset of the holder's.
	EscalationDisproven = "disproven"
	// EscalationUnknown: anything short of proven or disproven.
	EscalationUnknown = "unknown"
)

// assumeChainRules are the techniques whose only gain is authority an existing
// principal already holds, reached by becoming that principal: sts:AssumeRole
// into it (aws-privesc-15), or rewriting its trust policy and then assuming it
// (aws-privesc-16). Holding the action escalates only when the principal it
// reaches holds something the holder does not; every other technique writes or
// mints authority of its own and is an escalation by construction.
//
// "Holds something the holder does not" is not the tier ranking: AWS tiers are
// only normal and admin, and a sideways move into a role with wider data
// access (s3:*, secrets) is a real escalation of reach. So a path is proven
// when a reached principal is known to be of a higher tier, disproven only
// when every reached principal's grants are provably contained in the
// holder's (permissionsContained), and unknown otherwise.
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

// externalGradeMaxAge bounds how old another connector's read of a principal
// may be before it stops disproving: the same tolerance as organization
// evidence (one missed 12h cycle).
const externalGradeMaxAge = AWSOrganizationMaxAge

// Escalation proof details, per rule shape.
type proofWording struct{ proven, disproven, unknown string }

var proofDetails = map[string]proofWording{
	"aws-privesc-15": {
		proven:    "a role this principal can assume holds higher privilege",
		disproven: "every role this principal can assume was read, and each grants nothing this principal does not already hold",
		unknown:   "a role this principal can assume was not fully read, lies outside this connector, or grants something this principal does not hold",
	},
	"aws-privesc-16": {
		proven:    "a role whose trust policy this principal can rewrite holds higher privilege",
		disproven: "every role whose trust policy this principal can rewrite was read, and each grants nothing this principal does not already hold",
		unknown:   "a role whose trust policy this principal can rewrite was not fully read, lies outside this connector, or grants something this principal does not hold",
	},
}

// targetStanding is what is known about one principal a path reaches.
type targetStanding int

const (
	targetUnknown     targetStanding = iota
	targetNotHigher                  // its grants are contained in the holder's
	targetHigher                     // known to be of a higher tier
	targetUnreachable                // its read trust policy does not admit the holder
)

// pendingProof is an assume-chain finding whose verdict waits for every
// principal's tier and permissions, and possibly for principals other
// connectors read.
type pendingProof struct {
	finding     int
	rule        string
	source      string
	sourceTier  privilegeTier
	sourcePerms []EffectivePermission
	targets     []string // every principal the path is known to reach
	complete    bool     // targets is the whole set the grant reaches
}

// proofIndex answers target standings from one sweep's analysis.
type proofIndex struct {
	byID        map[string]asset.Asset
	roles       []asset.Asset
	tiers       map[string]privilegeTier
	perms       map[string][]EffectivePermission
	unevaluable map[string]bool
}

func newProofIndex(assets []asset.Asset, tiers map[string]privilegeTier, perms map[string][]EffectivePermission, unevaluable map[string]bool) *proofIndex {
	idx := &proofIndex{byID: map[string]asset.Asset{}, tiers: tiers, perms: perms, unevaluable: unevaluable}
	for _, a := range assets {
		if isIAMAsset(a.Type) {
			idx.byID[a.ID] = a
		}
		if a.Type == "iam_role" {
			idx.roles = append(idx.roles, a)
		}
	}
	return idx
}

// standing grades a target in this sweep against the holder.
func (idx *proofIndex) standing(pp pendingProof, id string) targetStanding {
	a, inSweep := idx.byID[id]
	if !inSweep {
		return targetUnknown
	}
	trust := trustAdmits(a, pp.source)
	if needsTrust[pp.rule] && trust == admissionRefused {
		return targetUnreachable
	}
	tier, evaluated := idx.tiers[id]
	if evaluated && tier > pp.sourceTier && (trust == admissionGranted || !needsTrust[pp.rule]) {
		return targetHigher
	}
	if !evaluated || idx.unevaluable[id] || !permissionDataObserved(a) {
		return targetUnknown
	}
	if permissionsContained(idx.perms[id], pp.sourcePerms) {
		return targetNotHigher
	}
	return targetUnknown
}

// Trust admission of a holder by a role's trust policy.
type admission int

const (
	admissionUnknown admission = iota // no trust policy read, or only a Condition-gated path admits
	admissionGranted                  // an unconditional Allow admits the holder
	admissionRefused                  // the read trust policy admits the holder by no path
)

// trustAdmits reports whether role's trust policy lets principalARN assume it
// with sts:AssumeRole: by naming it, by a public "*" principal, or by
// delegating to its account. A Condition (ExternalId, MFA, SourceArn,
// PrincipalOrgID, ...) is not evaluated against the holder, so a path it gates
// is unknown, neither granted nor refused.
func trustAdmits(role asset.Asset, principalARN string) admission {
	doc := role.Metadata["trust_policy"]
	if doc == "" {
		return admissionUnknown
	}
	eval := EvaluateTrustPolicy(doc)
	named := slices.Contains(eval.AWSPrincipals, principalARN)
	gated := false
	for _, st := range parseTrustStatements(doc) {
		for _, path := range st.assumptionPaths() {
			if !strings.EqualFold(path.Effect, "Allow") || !path.matchesAction("sts:AssumeRole") {
				continue
			}
			names := named && slices.Contains(path.awsPrincipals(), principalARN)
			if !names && !path.principalHasWildcard() {
				continue
			}
			if len(path.conditions()) > 0 || !eval.PublicEntry && !named {
				gated = true
				continue
			}
			return admissionGranted
		}
	}
	for _, d := range AccountDelegations(doc) {
		switch {
		case !d.Admits(principalARN):
		case d.Conditional:
			gated = true
		default:
			return admissionGranted
		}
	}
	if gated {
		return admissionUnknown
	}
	return admissionRefused
}

// permissionsContained reports whether every grant of target is provably held
// by holder. target's Allows are read as an upper bound (its Denies and
// unresolved conditions only remove access); holder's covering Allow must be
// exact: not approximate, no NotAction/NotResource, and no Deny on the action
// at all. Anything this cannot decide reads as not contained.
func permissionsContained(target, holder []EffectivePermission) bool {
	for _, t := range target {
		if t.Effect == EffectDeny {
			continue
		}
		action, resource := strings.ToLower(t.Action), t.Resource
		if len(t.NotActions) > 0 {
			action = "*"
		}
		if resource == "" || len(t.NotResources) > 0 {
			resource = "*"
		}
		if !slices.ContainsFunc(holder, func(h EffectivePermission) bool {
			return exactAllow(h, holder) &&
				patternCoversPattern(strings.ToLower(h.Action), action) &&
				patternCoversPattern(cmpResource(h.Resource), resource)
		}) {
			return false
		}
	}
	return true
}

func cmpResource(r string) string {
	if r == "" {
		return "*"
	}
	return r
}

// exactAllow reports an Allow of holder that no condition, negation or Deny
// can narrow.
func exactAllow(h EffectivePermission, holder []EffectivePermission) bool {
	if h.Effect != EffectAllow || h.Approximate || len(h.NotActions) > 0 || len(h.NotResources) > 0 {
		return false
	}
	return !slices.ContainsFunc(holder, func(d EffectivePermission) bool {
		return d.Effect == EffectDeny && (d.Grant == h.Grant || d.Grant == "") &&
			(d.MatchesAction(h.Action) || patternsIntersect(strings.ToLower(d.Action), strings.ToLower(h.Action), false))
	})
}

// reached returns the principals a path's grant is known to reach: every
// concrete principal ARN it names, plus every role in the sweep the grant
// covers. complete is false when a scope is a wildcard or pattern: roles
// beyond the sweep may match.
func (idx *proofIndex) reached(rule, source string, perms []EffectivePermission) (targets []string, complete bool) {
	action := assumeChainRules[rule]
	seen := map[string]bool{}
	complete = true
	for _, scope := range AllowedResourceScopes(perms, action) {
		if isConcretePrincipalARN(scope) {
			if !seen[scope] {
				seen[scope] = true
				targets = append(targets, scope)
			}
			continue
		}
		complete = false
	}
	if !complete {
		for _, role := range idx.roles {
			if role.ID == source || seen[role.ID] || !allowedOnResource(perms, action, role.ID) {
				continue
			}
			seen[role.ID] = true
			targets = append(targets, role.ID)
		}
	}
	return targets, complete
}

// allowedOnResource reports whether action is allowed on arn by some Allow
// that no Deny of the same grant (or an account-wide one) covers there.
func allowedOnResource(perms []EffectivePermission, action, arn string) bool {
	for _, p := range perms {
		if p.Effect != EffectAllow || !p.MatchesAction(action) || !p.CoversResource(arn) {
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

// verdict decides a pending proof. external grades targets outside the sweep
// from what another connector already read (nil: none available).
func (pp pendingProof) verdict(idx *proofIndex, external func(pendingProof, string) targetStanding) (string, string) {
	words := proofDetails[pp.rule]
	allKnown := pp.complete
	for _, t := range pp.targets {
		s := idx.standing(pp, t)
		if _, inSweep := idx.byID[t]; !inSweep && external != nil {
			s = external(pp, t)
		}
		switch s {
		case targetHigher:
			return EscalationProven, words.proven
		case targetUnknown:
			allKnown = false
		}
	}
	if allKnown {
		return EscalationDisproven, words.disproven
	}
	return EscalationUnknown, words.unknown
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

// ResolveExternalTargets re-decides the undecided assume-chain findings with
// principals another connector already read and graded (Graded). An admin or
// can_escalate_to_admin grade proves, whatever its age, when the target's
// trust admits the holder (or the rule needs no trust). A target disproves
// only when its stored read is fresh (last_seen within externalGradeMaxAge)
// and its policies are contained in the holder's; a stale or uncontained
// one stays unknown.
func (r *AnalysisResult) ResolveExternalTargets(stored []asset.Asset, now time.Time) {
	byID := map[string]asset.Asset{}
	for _, a := range stored {
		if isIAMAsset(a.Type) && Graded(a) {
			byID[a.ID] = a
		}
	}
	external := func(pp pendingProof, id string) targetStanding {
		a, ok := byID[id]
		if !ok {
			return targetUnknown
		}
		trust := trustAdmits(a, pp.source)
		if needsTrust[pp.rule] && trust == admissionRefused {
			return targetUnreachable
		}
		switch a.Metadata[MetaPrivilegeTier] {
		case TierAdmin, TierCanEscalateToAdmin:
			if (trust == admissionGranted || !needsTrust[pp.rule]) && pp.sourceTier < tierAdmin {
				return targetHigher
			}
			return targetUnknown
		case TierStandard:
		default:
			return targetUnknown
		}
		if a.LastSeen.IsZero() || now.Sub(a.LastSeen) > externalGradeMaxAge {
			return targetUnknown
		}
		p, err := principalFromAsset(a)
		if err != nil {
			return targetUnknown
		}
		perms, err := effectivePermissions(p)
		if err != nil || !permissionsContained(perms, pp.sourcePerms) {
			return targetUnknown
		}
		return targetNotHigher
	}
	for _, pp := range r.pending {
		f := &r.Findings[pp.finding]
		if f.Escalation != EscalationUnknown {
			continue
		}
		f.Escalation, f.EscalationDetail = pp.verdict(r.proof, external)
	}
}
