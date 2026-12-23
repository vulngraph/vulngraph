package ciem

import (
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Escalation verdicts on a detected path (PrivescFinding.Escalation).
const (
	// EscalationProven: the path reaches authority the principal does not hold.
	EscalationProven = "proven"
	// EscalationDisproven: every principal the path reaches was fully read and
	// none is more privileged than the holder, or the holder is already admin.
	EscalationDisproven = "disproven"
	// EscalationUnknown: some principal the path reaches was not fully read or
	// lies outside this sweep, and none read is known to be more privileged.
	EscalationUnknown = "unknown"
)

// assumeChainRules are the techniques whose only gain is authority an existing
// principal already holds, reached by becoming that principal: sts:AssumeRole
// into it (aws-privesc-15), or rewriting its trust policy and then assuming it
// (aws-privesc-16). Holding the action escalates only when the principal it
// reaches is more privileged than the holder; every other technique writes or
// mints authority of its own and is an escalation by construction.
//
// "More privileged" is the tier ranking: admin above self-grant above a
// principal with ordinary grants. A fully read target that is not admin, not
// self-granting and holds no privesc path of its own is not more privileged;
// anything short of that is unknown, never "not higher".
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

// Escalation proof details, per rule shape.
type proofWording struct{ proven, disproven, unknown string }

var proofDetails = map[string]proofWording{
	"aws-privesc-15": {
		proven:    "a role this principal can assume holds higher privilege",
		disproven: "every role this principal can assume was read and none holds more privilege",
		unknown:   "the privilege of a role this principal can assume was not read, or the role is outside this connector",
	},
	"aws-privesc-16": {
		proven:    "a role whose trust policy this principal can rewrite holds higher privilege",
		disproven: "every role whose trust policy this principal can rewrite was read and none holds more privilege",
		unknown:   "the privilege of a role whose trust policy this principal can rewrite was not read, or the role is outside this connector",
	},
}

const proofSourceAdmin = "the principal already holds admin, so no role it reaches holds more"

// targetStanding is what is known about one principal a path reaches.
type targetStanding int

const (
	targetUnknown targetStanding = iota
	targetNotHigher
	targetHigher
)

// pendingProof is an assume-chain finding whose verdict waits for every
// principal's tier and paths, and possibly for principals other connectors read.
type pendingProof struct {
	finding    int
	rule       string
	sourceTier privilegeTier
	targets    []string // every principal the path is known to reach
	complete   bool     // targets is the whole set the grant reaches
}

// proofIndex answers target standings from one sweep's analysis.
type proofIndex struct {
	byID        map[string]asset.Asset
	roles       []asset.Asset
	tiers       map[string]privilegeTier
	unevaluable map[string]bool
	paths       map[string][]PrivescResult
	trust       map[string]TrustEvaluation
	delegations map[string][]AccountDelegation
}

func newProofIndex(assets []asset.Asset, tiers map[string]privilegeTier, unevaluable map[string]bool, paths map[string][]PrivescResult) *proofIndex {
	idx := &proofIndex{byID: map[string]asset.Asset{}, tiers: tiers, unevaluable: unevaluable, paths: paths,
		trust: map[string]TrustEvaluation{}, delegations: map[string][]AccountDelegation{}}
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

// standing grades a target against the holder's tier.
func (idx *proofIndex) standing(id string, sourceTier privilegeTier) targetStanding {
	a, inSweep := idx.byID[id]
	if !inSweep {
		return targetUnknown
	}
	tier, evaluated := idx.tiers[id]
	if evaluated && tier > sourceTier {
		return targetHigher
	}
	if !evaluated || idx.unevaluable[id] || !permissionDataObserved(a) || len(idx.paths[id]) > 0 {
		return targetUnknown
	}
	return targetNotHigher
}

// admits reports whether role's trust policy lets principalARN assume it, by
// naming it or by delegating to its account.
func (idx *proofIndex) admits(role asset.Asset, principalARN string) bool {
	doc := role.Metadata["trust_policy"]
	if doc == "" {
		return false
	}
	eval, ok := idx.trust[role.ID]
	if !ok {
		eval = EvaluateTrustPolicy(doc)
		idx.trust[role.ID] = eval
		idx.delegations[role.ID] = AccountDelegations(doc)
	}
	if slices.Contains(eval.AWSPrincipals, principalARN) {
		return true
	}
	return slices.ContainsFunc(idx.delegations[role.ID], func(d AccountDelegation) bool { return d.Admits(principalARN) })
}

// reached returns the principals a path's grant is known to reach: every
// concrete principal ARN it names, plus every role in the sweep the grant
// covers (and, for sts:AssumeRole, whose trust admits the holder). complete is
// false when a scope is a wildcard or pattern: roles beyond the sweep may match.
func (idx *proofIndex) reached(rule, source string, perms []EffectivePermission) (targets []string, complete bool) {
	action := assumeChainRules[rule]
	complete = true
	for _, scope := range AllowedResourceScopes(perms, action) {
		if isConcretePrincipalARN(scope) {
			targets = append(targets, scope)
			continue
		}
		complete = false
	}
	if !complete {
		for _, role := range idx.roles {
			if role.ID == source || slices.Contains(targets, role.ID) || !allowedOnResource(perms, action, role.ID) {
				continue
			}
			if needsTrust[rule] && !idx.admits(role, source) {
				continue
			}
			targets = append(targets, role.ID)
		}
	}
	return targets, complete
}

// allowedOnResource reports whether action is allowed on arn with no explicit
// Deny covering it.
func allowedOnResource(perms []EffectivePermission, action, arn string) bool {
	allowed := false
	for _, p := range perms {
		if !p.MatchesAction(action) || !p.CoversResource(arn) {
			continue
		}
		if p.Effect == EffectDeny {
			return false
		}
		allowed = true
	}
	return allowed
}

// verdict decides a pending proof. external grades targets outside the sweep
// from what another connector already read (nil: none available).
func (pp pendingProof) verdict(idx *proofIndex, external map[string]targetStanding) (string, string) {
	words := proofDetails[pp.rule]
	if pp.sourceTier == tierAdmin {
		return EscalationDisproven, proofSourceAdmin
	}
	allKnown := pp.complete
	for _, t := range pp.targets {
		s := idx.standing(t, pp.sourceTier)
		if _, inSweep := idx.byID[t]; !inSweep {
			if ext, ok := external[t]; ok {
				s = ext
			}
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
	var ids []string
	for _, pp := range r.pending {
		if r.Findings[pp.finding].Escalation != EscalationUnknown {
			continue
		}
		for _, t := range pp.targets {
			if _, inSweep := r.proof.byID[t]; !inSweep && !slices.Contains(ids, t) {
				ids = append(ids, t)
			}
		}
	}
	return ids
}

// ResolveExternalTargets re-decides the undecided assume-chain findings with
// principals another connector already read and graded (Graded). An admin
// grade there is more privileged than a holder short of admin; a standard
// grade (fully read, no admin, no path) is not. Anything else stays unknown.
func (r *AnalysisResult) ResolveExternalTargets(stored []asset.Asset) {
	external := map[string]targetStanding{}
	for _, a := range stored {
		if !isIAMAsset(a.Type) || !Graded(a) {
			continue
		}
		switch a.Metadata[MetaPrivilegeTier] {
		case TierAdmin:
			external[a.ID] = targetHigher
		case TierStandard:
			external[a.ID] = targetNotHigher
		}
	}
	for _, pp := range r.pending {
		f := &r.Findings[pp.finding]
		if f.Escalation != EscalationUnknown {
			continue
		}
		f.Escalation, f.EscalationDetail = pp.verdict(r.proof, external)
	}
}
