package ciem

import (
	"regexp"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Escalation verdicts on a detected path (PrivescFinding.Escalation).
//
// There is deliberately no "disproven": showing that a path reaches nothing
// the holder lacks needs data the collectors do not read (resource-based
// policies naming the target, policy variables, chains through the target's
// own grants), so an assume-chain path is proven or unknown, never cleared.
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
// construction.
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
	finding    int
	rule       string
	source     string
	sourceTier privilegeTier
	targets    []string // the principals the path is known to reach
}

// proofIndex answers target tiers from one sweep's analysis.
type proofIndex struct {
	byID  map[string]asset.Asset
	roles []asset.Asset
	tiers map[string]privilegeTier
}

func newProofIndex(assets []asset.Asset, tiers map[string]privilegeTier) *proofIndex {
	idx := &proofIndex{byID: map[string]asset.Asset{}, tiers: tiers}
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

// higher reports whether target (in this sweep) is known to be of a higher
// tier than the holder and, where the rule needs it, admits the holder.
func (idx *proofIndex) higher(pp pendingProof, target asset.Asset) bool {
	tier, evaluated := idx.tiers[target.ID]
	return evaluated && tier > pp.sourceTier && admitsFor(pp, target)
}

func admitsFor(pp pendingProof, target asset.Asset) bool {
	return !needsTrust[pp.rule] || trustAdmits(target, pp.source) == admissionGranted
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
	doc := role.Metadata["trust_policy"]
	if doc == "" {
		return admissionUnknown
	}
	statements := parseTrustStatements(doc)
	if len(statements) == 0 {
		return admissionUnknown
	}
	eval := EvaluateTrustPolicy(doc)
	named := slices.Contains(eval.AWSPrincipals, principalARN)
	undecided := false
	for _, st := range statements {
		if len(st.NotPrincipal) > 0 {
			undecided = true
			continue
		}
		for _, path := range st.assumptionPaths() {
			if !strings.EqualFold(path.Effect, "Allow") || !path.matchesAction("sts:AssumeRole") {
				continue
			}
			if slices.ContainsFunc(path.awsPrincipals(), func(p string) bool { return !decidablePrincipal.MatchString(p) }) {
				undecided = true
			}
			names := named && slices.Contains(path.awsPrincipals(), principalARN)
			if !names && !path.principalHasWildcard() {
				continue
			}
			if len(path.conditions()) > 0 || !eval.PublicEntry && !named {
				undecided = true
				continue
			}
			return admissionGranted
		}
	}
	for _, d := range AccountDelegations(doc) {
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

// reached returns the principals a path's grant is known to reach: every
// concrete principal ARN it names, plus every role in the sweep a wildcard or
// pattern scope covers. A scope with a policy variable (${aws:username}, …)
// resolves only at request time and reaches nothing decidable.
func (idx *proofIndex) reached(rule, source string, perms []EffectivePermission) []string {
	action := assumeChainRules[rule]
	seen := map[string]bool{}
	var targets []string
	patterns := false
	for _, scope := range AllowedResourceScopes(perms, action) {
		switch {
		case strings.Contains(scope, "${"):
			// Resolves only at request time: not a target, and not a pattern
			// over the sweep's roles either.
		case isConcretePrincipalARN(scope):
			if !seen[scope] {
				seen[scope] = true
				targets = append(targets, scope)
			}
		default:
			patterns = true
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
	return targets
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
	words := proofDetails[pp.rule]
	for _, t := range pp.targets {
		a, inSweep := idx.byID[t]
		if inSweep && idx.higher(pp, a) || !inSweep && external != nil && external(pp, t) {
			return EscalationProven, words.proven
		}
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
			return admitsFor(pp, a)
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
}
