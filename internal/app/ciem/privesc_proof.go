package ciem

// assumeChainRules are the techniques whose only gain is authority an existing
// principal already holds, reached by becoming that principal: sts:AssumeRole
// into it (aws-privesc-15), or rewriting its trust policy and then assuming it
// (aws-privesc-16). Holding the action escalates only when the principal it
// reaches is more privileged than the holder; every other technique writes or
// mints authority of its own and is an escalation by construction.
//
// GCP/Azure impersonation rules are not listed: their collectors carry no
// per-binding resource scope, so a target could never be named and the rule
// would be unprovable by construction rather than by evidence.
var assumeChainRules = map[string]bool{
	"aws-privesc-15": true,
	"aws-privesc-16": true,
}

// rewritesAnyTrust marks the assume-chain rules whose wildcard scope reaches
// every role in the account: a trust-policy write needs no consent from the
// target. sts:AssumeRole on "*" reaches only the roles whose own trust admits
// the holder, which this layer does not resolve, so it proves nothing.
var rewritesAnyTrust = map[string]bool{"aws-privesc-16": true}

// Escalation proof details carried on the finding.
const (
	proofTargetHigher  = "an assumable target is known to hold higher privilege"
	proofScopeHigher   = "the trust policy of any role in the account can be rewritten, and the account holds a more privileged principal"
	proofTargetUnknown = "no target this principal can assume is known to hold higher privilege: the target's privilege is unknown or not higher"
)

// escalationProof reports whether a detected path is a proven escalation and
// why. tierOf answers a principal's privilege tier only when its permissions
// were fully read and evaluated (ok=false is unknown, never "normal").
// scopeMax is the highest known tier in the source's account.
func escalationProof(p PrivescResult, sourceTier, scopeMax privilegeTier, tierOf func(id string) (privilegeTier, bool)) (proven bool, detail string) {
	if !assumeChainRules[p.Rule.ID] {
		return true, ""
	}
	for _, t := range p.TargetPrincipals {
		if tier, ok := tierOf(t); ok && tier > sourceTier {
			return true, proofTargetHigher
		}
	}
	if p.TargetPrincipal == AnyPrincipal && rewritesAnyTrust[p.Rule.ID] && scopeMax > sourceTier {
		return true, proofScopeHigher
	}
	return false, proofTargetUnknown
}
