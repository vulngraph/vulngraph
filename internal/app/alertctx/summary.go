package alertctx

import (
	"fmt"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// finish sets the deterministic one-paragraph summary of an asset context. An
// unavailable section reads "unmeasured", never as a clean result.
func finish(ac *AssetContext) {
	a := ac.Asset
	var where []string
	for _, v := range []string{a.Provider, a.AccountID, a.Region} {
		if v != "" {
			where = append(where, v)
		}
	}
	if a.Environment != "" {
		where = append(where, "env "+a.Environment)
	}
	switch {
	case a.Owner != "":
		where = append(where, "owner "+a.Owner)
	case a.OwnerSource == OwnerUnknown:
		where = append(where, "owner unknown")
	case a.OwnerSource == string(asset.OwnerSourceNone):
		where = append(where, "unowned")
	}
	head := a.Type + " " + a.Name
	if len(where) > 0 {
		head += " (" + strings.Join(where, ", ") + ")"
	}
	parts := []string{head, riskSentence(a, ac.Findings)}

	switch {
	case !ac.Exposure.Known:
		parts = append(parts, "internet exposure unmeasured")
	case ac.Exposure.Tier == asset.PublicAccessPossible:
		parts = append(parts, "possibly exposed to the internet (not confirmed)")
	case ac.Exposure.ExposedToInternet:
		parts = append(parts, "directly exposed to the internet")
	default:
		parts = append(parts, "no direct internet exposure")
	}

	if !ac.Blast.Known {
		parts = append(parts, "blast radius unmeasured")
	} else {
		s := fmt.Sprintf("blast radius %d assets", ac.Blast.Count)
		if ac.Blast.Truncated || ac.Blast.LowerBound != "" {
			s = "blast radius at least " + fmt.Sprintf("%d assets", ac.Blast.Count)
		}
		if ac.Blast.LowerBound != "" {
			s += " (" + ac.Blast.LowerBound + ")"
		}
		parts = append(parts, s)
	}

	parts = append(parts, findingsSentence(ac.Findings))

	if p := ac.Privileges; p != nil {
		switch {
		case !p.Known:
			parts = append(parts, "privilege escalation unmeasured")
		case p.CanEscalate:
			parts = append(parts, fmt.Sprintf("can escalate privileges (%d techniques)", len(p.Techniques)))
		default:
			parts = append(parts, "no privilege escalation path detected")
		}
	}
	ac.Summary = strings.Join(parts, "; ") + "."
}

func findingsSentence(f Findings) string {
	if !f.Known {
		return "open findings unmeasured"
	}
	atLeast := ""
	if f.Truncated {
		atLeast = "at least "
	}
	s := fmt.Sprintf("%s%d open findings", atLeast, f.Total)
	if sev := severityList(f.BySeverity); sev != "" {
		s += " (" + sev + ")"
	}
	if f.KnownExploited > 0 {
		s += fmt.Sprintf(", %d known exploited", f.KnownExploited)
	}
	if len(f.MustFix) > 0 {
		s += fmt.Sprintf(", %d must-fix", len(f.MustFix))
	}
	if f.RuntimeAlerts > 0 {
		s += fmt.Sprintf(", and %d runtime alerts", f.RuntimeAlerts)
	}
	return s
}

var severityOrder = []string{"critical", "high", "medium", "low", "info"}

// severityList renders counts in severity order, then any unknown severities
// alphabetically, so the string is deterministic.
func severityList(by map[string]int) string {
	var out []string
	known := map[string]bool{}
	for _, s := range severityOrder {
		known[s] = true
		if n := by[s]; n > 0 {
			out = append(out, fmt.Sprintf("%d %s", n, s))
		}
	}
	var rest []string
	for s := range by {
		if !known[s] {
			rest = append(rest, s)
		}
	}
	sort.Strings(rest)
	for _, s := range rest {
		out = append(out, fmt.Sprintf("%d %s", by[s], s))
	}
	return strings.Join(out, ", ")
}

// resultSummary reports resolution coverage so a caller cannot miss that an
// identifier did not resolve or that a lookup failed.
func resultSummary(r Result) string {
	var resolved int
	var unresolved, failed []string
	for _, id := range r.Identifiers {
		switch id.Status {
		case StatusResolved:
			resolved++
		case StatusLookupFailed:
			failed = append(failed, id.Input)
		default:
			unresolved = append(unresolved, id.Input)
		}
	}
	s := fmt.Sprintf("%d of %d identifiers resolved to %d assets", resolved, len(r.Identifiers), len(r.Assets)+len(r.OmittedAssets))
	if len(unresolved) > 0 {
		s += "; unresolved: " + strings.Join(unresolved, ", ")
	}
	if len(failed) > 0 {
		s += "; lookup failed (not proof of absence): " + strings.Join(failed, ", ")
	}
	if r.Truncated {
		s += "; output truncated"
	}
	return s + "."
}

// riskSentence leads with the asset's worst open finding score, the number
// investigate_resource and the finding pages state, then the graph-propagated
// score. A propagated score is unmeasured, never 0, when the graph engine does
// not serve one (only the stored, pre-propagation score was read), or when it
// is below the worst open finding: propagation only raises a score, so one
// below the asset's own finding does not count that finding.
func riskSentence(a AssetSummary, f Findings) string {
	var worst string
	switch {
	case !f.Known:
		worst = "worst open finding score unmeasured"
	case len(f.Top) == 0:
		worst = "no open finding scored"
	default:
		worst = fmt.Sprintf("worst open finding score %d/100", f.Top[0].Score)
	}
	switch {
	case a.RiskScoreSource != RiskSourceEngine:
		return worst + fmt.Sprintf("; propagated risk score unmeasured (the graph engine does not serve this asset; its stored score is %d/100)", a.RiskScore)
	case f.Known && len(f.Top) > 0 && a.RiskScore < f.Top[0].Score:
		return worst + fmt.Sprintf("; propagated risk score unmeasured (the graph engine's %d/100 does not count this asset's own findings)", a.RiskScore)
	}
	return worst + fmt.Sprintf("; propagated risk score %d/100", a.RiskScore)
}
