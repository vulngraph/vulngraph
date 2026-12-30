package ciem

import (
	"fmt"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// maxGapsNamed bounds how many unmeasured items an unknown verdict names.
const maxGapsNamed = 5

// identityAdmin reports an AWS principal whose own identity policies, under
// its permissions boundary, are admin (awsPolicyTier: an Allow of every action
// on every resource that no Deny takes away). Service control policies are left
// out on purpose: they bind every principal of the account alike (and never the
// management account), so they cannot make one principal of the account more
// privileged than another. A principal whose own permissions were not fully
// read is never one (awsOwnPermissionsObserved): an unread policy may hold the
// Deny that would make it less.
func identityAdmin(a asset.Asset, p Principal) bool {
	if p.Provider != "aws" || !awsOwnPermissionsObserved(a) {
		return false
	}
	own := slices.DeleteFunc(slices.Clone(p.Policies), func(pol Policy) bool { return pol.Type == PolicySCP })
	return awsPolicyTier(own) == tierAdmin
}

// PrivescRuleNotApplicable reports a rule AnalyzeIAMAssets never raises on
// principal a, whatever else the sweep read: every rule on a principal no one
// in scope can assume (PrivescNotApplicable), and every technique inside its
// account on an identity admin (identityAdmin reads a's own policies alone,
// never its SCPs). An assume chain out of the account still applies. The
// lifecycle may resolve such a finding on any sweep that read a, including a
// partial one, and whether or not unread SCPs leave a's tier unknown.
func PrivescRuleNotApplicable(a asset.Asset, ruleID string) bool {
	if PrivescNotApplicable(a) {
		return true
	}
	if assumeChainRules[ruleID] != "" || !isIAMAsset(a.Type) {
		return false
	}
	p, err := principalFromAsset(a)
	return err == nil && identityAdmin(a, p)
}

// pending builds the proof of one assume-chain path of principal a.
func (idx *proofIndex) pending(finding int, rule string, a asset.Asset, tier privilegeTier, perms []EffectivePermission) pendingProof {
	if idx.identityAdmin[a.ID] {
		tier = tierAdmin // nothing in its own account is more privileged
	}
	targets, open := idx.reached(rule, a.ID, perms)
	return pendingProof{finding: finding, rule: rule, source: a.ID, sourceAccount: a.AccountID,
		sourceTier: tier, sourcePerms: perms, targets: targets, open: open}
}

// refuteAssumeChains drops the assume-chain paths that are refuted: not proven,
// and nothing about them left unmeasured (gaps). Every other path is kept,
// without the targets whose read trust policy refuses the holder (trustRefuses):
// no can_escalate_to edge is written to a role the holder cannot assume.
func refuteAssumeChains(d detectedPaths, idx *proofIndex) []PrivescResult {
	var out []PrivescResult
	for _, p := range d.paths {
		if assumeChainRules[p.Rule.ID] != "" {
			pp := idx.pending(0, p.Rule.ID, d.asset, idx.tiers[d.asset.ID], d.perms)
			if verdict, _ := pp.verdict(idx, nil); verdict != EscalationProven && len(pp.gaps(idx)) == 0 {
				continue
			}
			p.TargetPrincipals = slices.DeleteFunc(slices.Clone(p.TargetPrincipals), func(t string) bool {
				return idx.trustRefuses(p.Rule.ID, t, d.asset.ID)
			})
		}
		out = append(out, p)
	}
	return out
}

// EscalationPair is a principal and another principal one of its paths
// names: a holder and its target (AnalysisResult.Refused), or a rule and the
// principal it is raised on (AnalysisResult.RefusedByTrust: Source is the
// principal, Target the rule id).
type EscalationPair struct{ Source, Target string }

// noteReach records what d's paths reach before any is refuted: every
// principal they name as a target (SourcesReaching), the assume-chain targets
// whose read trust policy refuses the holder (Refused), and the assume-chain
// paths every target of which refuses it, with no grant left unresolved
// (RefusedByTrust). A target role's trust policy changing changes what its
// holders' paths conclude though the holders did not change. observed: the
// holder is an EdgeSource (its own permissions were read in full).
func (r *AnalysisResult) noteReach(d detectedPaths, observed bool) {
	idx, src := r.proof, d.asset.ID
	for _, p := range d.paths {
		targets := slices.Clone(p.TargetPrincipals)
		var open []string
		if assumeChainRules[p.Rule.ID] != "" {
			pp := idx.pending(0, p.Rule.ID, d.asset, idx.tiers[src], d.perms)
			targets, open = slices.Concat(targets, pp.targets), pp.open
		}
		slices.Sort(targets)
		targets = slices.Compact(targets)
		r.reaches[src] = append(r.reaches[src], targets...)
		// A refusal is a verdict only for a holder whose own permissions were
		// read in full (EdgeSources): an unread group or inline policy may hold
		// another grant into the same target, or into one that admits it.
		if !needsTrust[p.Rule.ID] || !observed {
			continue
		}
		refused := 0
		for _, t := range targets {
			if idx.trustRefuses(p.Rule.ID, t, src) {
				r.Refused = append(r.Refused, EscalationPair{Source: src, Target: t})
				refused++
			}
		}
		if len(targets) > 0 && refused == len(targets) && len(open) == 0 {
			r.RefusedByTrust = append(r.RefusedByTrust, EscalationPair{Source: src, Target: p.Rule.ID})
		}
	}
}

// SourcesReaching returns, sorted, the principals whose detected paths name
// a principal in changed as a target, refuted or not: their findings and
// escalation edges are evaluated again when only that target changed.
func (r AnalysisResult) SourcesReaching(changed map[string]bool) []string {
	var out []string
	for src, targets := range r.reaches {
		if slices.ContainsFunc(targets, func(t string) bool { return changed[t] }) {
			out = append(out, src)
		}
	}
	slices.Sort(out)
	return out
}

// trustRefuses reports a target of rule that source cannot become: the rule
// needs the target's trust (needsTrust), and its trust policy was read, by
// this sweep or by the connector that owns it (external), and admits source
// by no principal, wildcard or account delegation. An unread trust policy is
// unknown, never a refusal.
func (idx *proofIndex) trustRefuses(rule, target, source string) bool {
	a, read := idx.byID[target]
	if !read {
		a, read = idx.external[target]
	}
	return read && needsTrust[rule] && idx.trustOf(a).admits(source) == admissionRefused
}

// TrustPolicyRead reports whether any IAM principal in stored carries a read
// trust policy: only then can AnalyzeIAMAssetsWith refute a path into one.
func TrustPolicyRead(stored []asset.Asset) bool {
	return slices.ContainsFunc(stored, func(a asset.Asset) bool {
		return isIAMAsset(a.Type) && a.Metadata["trust_policy"] != ""
	})
}

// gaps names what an assume-chain verdict could not measure. Empty means
// every principal the path reaches is read, in the holder's own account, has
// no path of its own and grants nothing the holder lacks, or (for
// sts:AssumeRole) refuses the holder.
func (pp pendingProof) gaps(idx *proofIndex) []string {
	var out []string
	for _, scope := range pp.open {
		if strings.Contains(scope, "${") {
			out = append(out, "the grant on "+scope+" resolves only at request time")
			continue
		}
		out = append(out, "the grant on "+scope+" reaches roles in accounts whose roles were not listed in full")
	}
	for _, t := range pp.targets {
		a, inSweep := idx.byID[t]
		if !inSweep {
			switch ext, read := idx.external[t]; {
			case idx.trustRefuses(pp.rule, t, pp.source):
			case idx.externalStale[t] != "":
				out = append(out, t+": "+idx.externalStale[t])
			case read && ext.Metadata["trust_policy"] != "":
				out = append(out, t+" is in another account, and its trust policy, read by its own connector, does not refuse this principal")
			default:
				out = append(out, t+" was not read")
			}
			continue
		}
		if idx.trustRefuses(pp.rule, t, pp.source) {
			// The holder cannot become it, so nothing it holds or reaches
			// counts, whatever its account or how much of it was read.
			continue
		}
		if a.AccountID != pp.sourceAccount {
			out = append(out, t+" is in another account, under other service control policies")
			continue
		}
		if idx.identityAdmin[pp.source] {
			continue // every grant in its own account is already the holder's
		}
		perms, evaluated := idx.perms[t]
		if _, tiered := idx.tiers[t]; !evaluated || !tiered || !permissionDataObserved(a) {
			out = append(out, t+": its policies were not read")
			continue
		}
		switch {
		case idx.escalates[t]:
			out = append(out, t+" can escalate further on its own")
		case contained(pp.sourcePerms, perms):
		default:
			out = append(out, t+" grants permissions this principal does not hold")
		}
	}
	if len(out) > maxGapsNamed {
		out = append(out[:maxGapsNamed], fmt.Sprintf("%d more", len(out)-maxGapsNamed))
	}
	return out
}

// contained reports whether holder already allows everything target allows.
// It is conservative: any approximate entry, any Deny of the holder's that the
// target does not share, or any target Allow no single holder Allow covers
// (action pattern and whole resource scope) is not contained.
func contained(holder, target []EffectivePermission) bool {
	for _, p := range slices.Concat(holder, target) {
		if p.Approximate {
			return false
		}
	}
	for _, d := range holder {
		if d.Effect == EffectDeny && !slices.ContainsFunc(target, func(t EffectivePermission) bool { return sameEntry(t, d) }) {
			return false
		}
	}
	for _, t := range target {
		if t.Effect != EffectAllow {
			continue
		}
		if !slices.ContainsFunc(holder, func(h EffectivePermission) bool { return covers(h, t) }) {
			return false
		}
	}
	return true
}

// covers reports whether holder Allow h covers target Allow t whole.
func covers(h, t EffectivePermission) bool {
	if h.Effect != EffectAllow || len(h.NotResources) > 0 || strings.Contains(h.Resource, "${") {
		return false
	}
	if len(t.NotActions) > 0 || len(t.NotResources) > 0 {
		// A negated target grant is everything but its exceptions: only an
		// unrestricted holder grant covers it.
		return len(h.NotActions) == 0 && h.Action == "*" && (h.Resource == "*" || h.Resource == "")
	}
	// A pattern is a set, not a literal action. Only suppress a path when
	// containment is proven; uncertain wildcard combinations retain it.
	if len(h.NotActions) > 0 {
		if strings.ContainsAny(t.Action, "*?") || !h.MatchesAction(t.Action) {
			return false
		}
	} else if !patternCoversPattern(strings.ToLower(h.Action), strings.ToLower(t.Action)) {
		return false
	}
	return h.CoversResource(t.Resource)
}

func sameEntry(a, b EffectivePermission) bool {
	return a.Effect == b.Effect && a.Action == b.Action && a.Resource == b.Resource && a.Grant == b.Grant &&
		slices.Equal(a.NotActions, b.NotActions) && slices.Equal(a.NotResources, b.NotResources)
}

// scopeAccount is the account segment of an IAM ARN pattern, "" when the
// pattern names no single account ("*", "arn:aws:iam::*:role/x").
func scopeAccount(scope string) string {
	parts := strings.SplitN(scope, ":", 6)
	if len(parts) < 6 || strings.ContainsAny(parts[4], "*?") {
		return ""
	}
	return parts[4]
}
