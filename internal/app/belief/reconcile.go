package belief

import (
	"fmt"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// SeverityInputs are the cited facts the deterministic reconciler weighs. Every
// field that influences the verdict becomes an Evidence clause, so the resulting
// belief can defend itself.
type SeverityInputs struct {
	FindingID, ResourceID string
	// ResourceType is the finding's resource type. A type the blast walk
	// cannot leave (graphschema.BlastUnwalkedReason) has an unmeasured blast
	// by construction, which says nothing about how settled its verdict is.
	ResourceType string
	Score        uint8
	Band         string // enrich.Band value: page|high|pipeline|monitor
	// MustFixClass is the enrich must-fix class:
	// must_fix|elevated|contained|controlled|routine|"" (unenriched). Only the three
	// decisive ones move the severity below; routine and elevated leave it
	// band-derived, which is what makes them adjudicatable (disagreement.go).
	MustFixClass  string
	MustFixReason string
	TrustEntry    string // iam_role inbound assumability, if known
	// PageFloor reports that an enrich source asserted "this always pages"
	// (KEV, a page-level active-compromise detection, a context-independent
	// critical). No must-fix demotion may ground such a finding below the
	// severity of the page band.
	PageFloor bool
	// HighFloor reports a reach-independent threat/signal floor at the high
	// band or above (a GuardDuty C&C/Backdoor detection on an internal host, a
	// live leaked credential). The same rule as PageFloor one band down: a
	// contained/controlled verdict is a claim about the internet path, which
	// this floor asserts urgency independently of.
	HighFloor bool
}

// bandToSeverity maps an enrich band to a severity floor for the score-derived case.
func bandToSeverity(band string) finding.Severity {
	switch band {
	case string(enrich.BandPage):
		return finding.SeverityCritical
	case string(enrich.BandHigh):
		return finding.SeverityHigh
	case string(enrich.BandPipeline):
		return finding.SeverityMedium
	default:
		return finding.SeverityLow
	}
}

// highScoreOverstates is the clause a capping class adds about the score. Only
// a page or high band is a high score; on a lower band the cap stands alone,
// or the claim would contradict the score evidence beside it.
func highScoreOverstates(band string) string {
	switch band {
	case string(enrich.BandPage), string(enrich.BandHigh):
		return ", so the high score overstates true severity"
	}
	return ""
}

// Reconcile derives a grounded true-severity Belief from a finding's enrich score
// and must-fix classification. must-fix is strong evidence and can cap the raw
// score band — closing the "score 92 but not urgent" incoherence. Every branch
// cites its fact. A belief is confirmed at high confidence only when its
// decisive evidence was observed; one resting on a modeled internet path is
// proposed at medium confidence.
func Reconcile(in SeverityInputs, now time.Time) Belief {
	ev := []Evidence{{
		Clause: fmt.Sprintf("enriched risk score %d (band %q)", in.Score, in.Band),
		Source: "enrich_score",
		Fact:   fmt.Sprintf("%d/%s", in.Score, in.Band),
	}}
	sev := bandToSeverity(in.Band)
	claim := "score-derived true severity; no must-fix signal"
	if in.MustFixClass == "" {
		// Set before the floors append to it, so their clauses survive.
		claim = "score-derived true severity; reach and exposure are unknown (no must-fix class: not classified, or its evidence was missing)"
	}

	switch in.MustFixClass {
	case "controlled":
		sev = finding.SeverityLow
		claim = "controlled — an observed compensating control (MFA-required or non-admin SSO entry, or an inactive or MFA-gated keyless user) gates the path" + highScoreOverstates(in.Band)
		// Fact is the instance-specific control detail (in.MustFixReason),
		// not the coarse class label "controlled" — two DIFFERENT resources'
		// controlled-by-different-controls facts must never collapse under
		// dedupeEvidence's (Source, Fact) key just because they share a
		// class. See dedupeEvidence's doc for why Fact must be the observed
		// value, not a category.
		reason := in.MustFixReason
		if reason == "" {
			reason = "controlled verdict recorded without a control detail"
		}
		ev = append(ev, Evidence{Clause: reason, Source: "must_fix", Fact: reason})
		if in.TrustEntry != "" {
			ev = append(ev, Evidence{Clause: "role inbound assumability", Source: "trust_entry", Fact: in.TrustEntry})
		}
	case "contained":
		sev = finding.SeverityLow
		claim = "contained — a real finding whose risk is capped" + highScoreOverstates(in.Band)
		// Contained has several grounds, and only some are about the internet
		// path: a revoked credential in a public repository is readable by
		// anyone yet works for no one. Cite the instance's own reason, as the
		// branches around it do, never a static "no internet path".
		reason := in.MustFixReason
		if reason == "" {
			reason = "contained verdict recorded without a reason"
		}
		ev = append(ev, Evidence{Clause: reason, Source: "must_fix", Fact: reason})
	case "must_fix":
		sev = finding.SeverityCritical
		claim = "must-fix — the deterministic must-fix rule is met"
		// Cite the same accurate, already-computed reason string every other
		// must-fix-derived branch uses (mustFixReason in enrich/mustfix.go) —
		// not a synthesized "reachable=%t hops=%d" clause, whose inputs
		// (SeverityInputs.Reachable/Hops) were never populated by any caller
		// and always rendered Go's zero values, contradicting the "must-fix
		// — reachable..." claim on the very same belief.
		reason := in.MustFixReason
		if reason == "" {
			reason = "must-fix evidence recorded without a reason string"
		}
		// Fact is the instance-specific reason string, not the coarse class
		// label "must_fix" — see the "controlled" branch's comment above for
		// why.
		ev = append(ev, Evidence{Clause: reason, Source: "must_fix", Fact: reason})
	case "elevated":
		claim = "elevated — high-signal but not the full must-fix picture"
		// Cite in.MustFixReason, not a static generic clause — elevated is the
		// ONLY class that can carry the "blast radius unmeasured" fragment
		// (must_fix itself requires blastKnown, see mustfix.go's promotion
		// condition), so a generic "partial must-fix conditions met" clause
		// discarded exactly the disclosure that fragment exists to
		// surface. Same instance-specific-Fact rule as the other branches above.
		reason := in.MustFixReason
		if reason == "" {
			reason = "partial must-fix conditions met"
		}
		ev = append(ev, Evidence{Clause: reason, Source: "must_fix", Fact: reason})
	case "unproven":
		claim = "unproven — a privilege-escalation path whose escalation was not measured (its target's privilege or trust was not read)"
		reason := in.MustFixReason
		if reason == "" {
			reason = "unproven escalation recorded without a reason"
		}
		ev = append(ev, Evidence{Clause: reason, Source: "must_fix", Fact: reason})
	}

	// A page floor outranks the must-fix demotions, exactly as it outranks
	// suppression and ceilings in enrich.Aggregate: a demotion here would
	// confirm a known-exploited finding as Low and take it out of adjudication.
	//
	// The floor is cited whether or not it moved the severity: it is what
	// confirms a verdict whose reach was modeled or whose evidence was not all
	// measured, and a reader of the belief must be able to see it.
	if in.PageFloor {
		ev = append(ev, Evidence{Clause: "an enrich source floors this finding at the page band", Source: "enrich_score", Fact: "page_floor"})
	}
	if pageSev := bandToSeverity("page"); in.PageFloor && sev != pageSev {
		sev = pageSev
		claim += " — but an active page-level signal (KEV / active compromise) floors it at " + string(pageSev)
	}
	if in.HighFloor && (sev == finding.SeverityLow || sev == finding.SeverityMedium) {
		sev = finding.SeverityHigh
		claim += " — but a reach-independent active-threat or leaked-credential signal floors it at " + string(sev)
		ev = append(ev, Evidence{Clause: "a reach-independent enrich source floored this finding to the high band", Source: "enrich_score", Fact: "high_floor"})
	}

	// Deterministic is how the verdict was formed, not how well it is
	// evidenced. A must-fix or elevated verdict that rests on a modeled
	// internet path (a graph walk, not an observed connection) is the rule's
	// answer pending confirmation: proposed at medium confidence. A page floor
	// (KEV, active compromise) is observed exploitation and confirms it.
	confidence, status := ConfidenceHigh, StatusConfirmed
	if in.MustFixClass == "unproven" {
		// The class says its escalation was not measured, so its belief is
		// always the rule's answer pending confirmation, never confirmed:
		// thousands of roles sharing one unread grant would otherwise be
		// confirmed high beliefs.
		confidence, status = ConfidenceMedium, StatusProposed
	}
	// A blank must-fix class is no verdict: the finding was not classified, or
	// the classifier failed open on missing reach, exposure or deployment
	// evidence. The severity is then the score's alone, and the belief must not
	// read as confirmed reach. A page floor (KEV, active compromise) still
	// confirms the severity; without one it is proposed at medium confidence.
	if in.MustFixClass == "" {
		ev = append(ev, Evidence{Clause: "no must-fix class: reach and exposure were not established", Source: "must_fix", Fact: "unclassified"})
		if in.PageFloor {
			claim += " — the severity is confirmed by a page-level signal (KEV / active compromise), not by reach"
		} else {
			confidence, status = ConfidenceMedium, StatusProposed
		}
	}
	// A must-fix or elevated verdict resting on a modeled internet path, or on
	// evidence its own reason says was not measured (a deployment or an
	// escalation target unread, or a blast walk that can be measured but was
	// not), is the rule's answer pending confirmation: proposed, unless a page
	// floor (KEV, active compromise) confirms the severity on its own. A sink's
	// blast (a package, bucket or secret the graph does not walk out of) is
	// unmeasured by construction, so it never withholds confirmation.
	if (in.MustFixClass == "must_fix" || in.MustFixClass == "elevated") && !in.PageFloor {
		var why []string
		if enrich.ReachModeled(in.MustFixReason) {
			why = append(why, "the internet path is modeled from the graph, not observed")
			ev = append(ev, Evidence{Clause: "internet reachability is a modeled graph path, not an observed connection", Source: "reachability", Fact: "modeled"})
		}
		walkable := graphschema.BlastUnwalkedSeedReason(in.ResourceType, in.ResourceID) == ""
		if enrich.ReasonLeavesEvidenceUnmeasured(in.MustFixReason, walkable) {
			why = append(why, "part of its evidence was not measured")
			ev = append(ev, Evidence{Clause: "the must-fix reason names evidence that was not measured", Source: "evidence_gap", Fact: "unmeasured"})
		}
		if len(why) > 0 {
			confidence, status = ConfidenceMedium, StatusProposed
			claim += " — " + strings.Join(why, ", and ") + ", so the verdict is not confirmed"
		}
	}

	return Belief{
		FindingID:  in.FindingID,
		ResourceID: in.ResourceID,
		Claim:      claim,
		Severity:   sev,
		Confidence: confidence,
		Status:     status,
		Evidence:   ev,
		Provenance: "deterministic",
		CreatedAt:  now,
	}
}
