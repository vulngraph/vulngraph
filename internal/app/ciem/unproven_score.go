package ciem

import "github.com/vulngraph/vulngraph/internal/app/asset"

// unprovenScoreCap is the most an assume-chain path whose escalation is
// unknown adds to its principal's score: below a proven medium path (45), so
// a proven escalation always outranks one nobody measured, and below the
// Identity page's "score ≥ 70" preset, which thousands of roles sharing one
// wildcard sts:AssumeRole grant otherwise saturated.
const unprovenScoreCap = 40

// scoringInput is what a principal's score was computed from: its row before
// the bump, and its detected paths.
type scoringInput struct {
	base  asset.Asset
	paths []PrivescResult
}

// rescoreUnproven scores every principal again from its paths, weighing a
// rule whose every finding on the principal is an unknown escalation at no
// more than unprovenScoreCap. A path with no finding (an identity admin's own
// techniques) and a proven one keep their full weight. It runs once the
// verdicts are decided, and again when ResolveExternalTargets changes them.
func (r *AnalysisResult) rescoreUnproven() {
	unknown, proven := map[string]bool{}, map[string]bool{}
	for _, f := range r.Findings {
		key := f.PrincipalID + "\x00" + f.RuleID
		if f.Escalation == EscalationUnknown && !f.TargetUnread {
			unknown[key] = true
		} else {
			proven[key] = true
		}
	}
	for i := range r.ScoredAssets {
		a := &r.ScoredAssets[i]
		in, ok := r.scoring[a.ID]
		if !ok {
			continue
		}
		id := a.ID
		a.RiskScore = privescScore(in.paths, in.base, func(rule string) bool {
			key := id + "\x00" + rule
			return unknown[key] && !proven[key]
		})
	}
}
