package findingctx

import (
	"fmt"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// buildNarrative turns a finding's graph context into a plain-English risk story
// — the "why this matters (or doesn't)" an analyst would otherwise assemble by
// hand from the exposure flags, blast radius, identity chain, and supply-chain
// path. It is deterministic templating over signals already in the pack (no LLM
// call), so it is free, stable, and unit-testable. The reasoner's rationale
// (respond.Decide) stays the authoritative judgement; this is the readable
// framing rendered above it and returned by the MCP get_finding_context tool.
//
// The verdict clause deliberately names the deployed-vs-installed / not-reachable
// no meaningful risk when the signals support it — the graph-grounded answer that is
// the platform's flagship differentiator.
func buildNarrative(pack respond.ContextPack) string {
	f := pack.Finding
	var s []string

	// 1. What and where, with CVE exploitability if present.
	subject := f.ResourceName
	if subject == "" {
		subject = f.ResourceID
	}
	// A title that is already a sentence (GuardDuty's "…from an external IP
	// address.") loses its full stop, or the join reads "address. on arn:…".
	lead := strings.TrimRight(strings.TrimSpace(f.Title), ".")
	if subject != "" {
		lead += fmt.Sprintf(" on %s", subject)
		if f.ResourceType != "" {
			lead += fmt.Sprintf(" (%s)", f.ResourceType)
		}
	}
	s = append(s, lead+".")
	if cve := pack.CVE; cve != nil && cve.CVEID != "" {
		var q []string
		if cve.KEV {
			q = append(q, "actively exploited (CISA KEV)")
		}
		if cve.EPSS > 0 {
			q = append(q, fmt.Sprintf("EPSS %.0f%%", cve.EPSS*100))
		}
		if target := cve.FixTarget(); target != "" {
			q = append(q, "fixed in "+target)
		}
		if len(q) > 0 {
			s = append(s, fmt.Sprintf("%s is %s.", cve.CVEID, strings.Join(q, ", ")))
		}
	}

	// Direct access comes from current finding evidence. The score can also
	// carry a modeled inbound path when direct access has never been observed.
	switch {
	case pack.SupplyChain != nil && f.ResourceType == "package":
		if sentence := packageExposureSentence(pack); sentence != "" {
			s = append(s, sentence)
		}
	case pack.Exposure.InternetFacing && pack.Exposure.PossiblyExposed():
		s = append(s, "A finding reports public access to this resource, but its exposure is graded possible, not confirmed.")
	case pack.Exposure.InternetFacing && pack.Exposure.PrivescPeer:
		s = append(s, "Findings provide evidence of public access and a privilege-escalation path on this resource.")
	case pack.Exposure.InternetFacing:
		s = append(s, "A finding provides evidence of public access to this resource.")
	case !pack.Exposure.PeersKnown:
		s = append(s, "Peer evidence for direct public access is incomplete.")
	default:
		s = append(s, "The findings reviewed contain no confirmation of direct public access.")
	}
	if pack.Exposure.PublicRepository {
		s = append(s, "The repository is public, so its source is disclosed; that is not public access to a running resource.")
	}
	if pack.Exposure.PrivescPeer && !pack.Exposure.ObservedPublicAccess() {
		s = append(s, "A peer finding identifies a privilege-escalation path.")
	}
	if !pack.Exposure.InternetFacing && transitivelyReachable(f) {
		s = append(s, "The stored reach assessment is modeled: "+f.MustFixReason+".")
	}

	// 3. Reachability / blast radius.
	if !pack.Blast.Known && pack.Blast.UnmeasuredReason != "" {
		s = append(s, "The blast radius is unmeasured: "+pack.Blast.UnmeasuredReason+".")
	} else if !pack.Blast.Known {
		s = append(s, "The blast radius is unmeasured.")
	} else if pack.Blast.Count > 0 {
		reach := fmt.Sprintf("An attacker who compromised it could reach %d other asset%s", pack.Blast.Count, plural(pack.Blast.Count))
		if pack.Blast.LowerBound != "" {
			reach = fmt.Sprintf("An attacker who compromised it could reach at least %d other asset%s", pack.Blast.Count, plural(pack.Blast.Count))
		}
		if bt := topByType(pack.Blast.ByType); bt != "" {
			reach += " (" + bt + ")"
		}
		s = append(s, reach+".")
		if pack.Blast.LowerBound != "" {
			s = append(s, "That is a lower bound: "+pack.Blast.LowerBound+".")
		}
	} else if pack.Blast.LowerBound != "" {
		// A zero that is a floor is no answer: the reach is unmeasured, as
		// where.blast says, never "touches nothing".
		s = append(s, "The blast radius is unmeasured: nothing modelled is reachable from it, but that is a lower bound: "+pack.Blast.LowerBound+".")
	} else {
		s = append(s, "The graph walk returned no reachable assets.")
	}

	// 4. Identity chain.
	if id := pack.Identity; id != nil && id.ExecutesAsID != "" {
		clause := "It executes as " + id.ExecutesAsID
		if n := len(id.FederatedRepoIDs); n > 0 {
			clause += fmt.Sprintf(", whose role %d repo%s can assume via federated access", n, plural(n))
		}
		s = append(s, clause+".")
	}

	// Repository lineage identifies workloads to investigate for this package.
	if sc := pack.SupplyChain; sc != nil || (f.Source == "supply_chain" && f.ResourceType == "package") {
		s = append(s, sc.Summary())
	}

	// 6. Verdict — the graph-grounded "so what".
	s = append(s, verdict(pack))

	// 7. Where the fix lands, if known.
	if hint := pack.Impact.FixLocation.Hint; hint != "" {
		s = append(s, "Fix: "+hint)
	}

	return strings.Join(s, " ")
}

// packageExposureSentence states a package's exposure, which is its running
// workloads' exposure: a package purl has no exposed_to_internet edge of its own,
// so the absence of one on it says nothing. Empty when nothing runs the package,
// which the lineage summary already states.
func packageExposureSentence(pack respond.ContextPack) string {
	sc := pack.SupplyChain
	switch {
	case pack.Exposure.InternetFacing:
		return "A workload running this package has confirmed internet exposure."
	case pack.Exposure.PossiblyExposed():
		return "A workload running this package may be reachable from the internet (possible-tier exposure)."
	case pack.Exposure.ModeledReach():
		return "A workload running this package has a modeled internet path (the reach its must-fix verdict rests on)."
	case pack.Exposure.EdgeKnown && sc.State() == asset.DeployDeployed:
		return "No workload running this package has an observed internet exposure."
	case pack.Exposure.EdgeKnown:
		return ""
	}
	return "Whether a workload running this package is internet-exposed is unknown."
}

// transitivelyReachable reports whether the enrich pipeline's internet-hops BFS
// (sources_reach.go) found this finding reachable from an internet-exposed asset
// via a transitive (>=1 hop) path — the SAME fact must_fix_reason already renders
// (e.g. "reachable from an internet-exposed asset (2 hops)", "internet-reachable
// (2 hops)", or the identity-assumable phrasing). It deliberately reuses
// enrich.ReachabilityEvidenced — the exact predicate consistency.go's INV-1 gate
// uses to decide whether a must-fix class rests on reachability evidence — rather
// than re-parsing the reason string with a second, potentially drifting pattern.
// findingctx has no separate hop-count field; this is read off the persisted
// finding, not recomputed.
func transitivelyReachable(f finding.Finding) bool {
	return enrich.ReachabilityEvidenced(f.MustFixClass, f.MustFixReason)
}

// verdict is the one-line risk call derived purely from the signals.
func verdict(pack respond.ContextPack) string {
	kev := pack.CVE != nil && pack.CVE.KEV
	exposed := pack.Exposure.ObservedPublicAccess()
	switch {
	case exposed && kev:
		return "Prioritize this exposure: CISA lists the vulnerability as exploited in the wild."
	case exposed:
		return "Review access to the affected resource and the impact of the finding."
	case transitivelyReachable(pack.Finding):
		return "Verify the modeled entry point and path to the affected resource."
	case kev:
		return "CISA lists the vulnerability as exploited in the wild. Verify which workloads use the affected version."
	default:
		return "Use the available exposure and blast-radius evidence to prioritize investigation."
	}
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// topByType renders the blast breakdown as "12 ec2_instance, 6 rds_instance",
// largest first, capped so the sentence stays readable.
func topByType(byType map[string]int) string {
	if len(byType) == 0 {
		return ""
	}
	type kv struct {
		t string
		n int
	}
	kvs := make([]kv, 0, len(byType))
	for t, n := range byType {
		kvs = append(kvs, kv{t, n})
	}
	sort.Slice(kvs, func(i, j int) bool {
		if kvs[i].n != kvs[j].n {
			return kvs[i].n > kvs[j].n
		}
		return kvs[i].t < kvs[j].t
	})
	const max = 3
	parts := make([]string, 0, max)
	for i, e := range kvs {
		if i == max {
			parts = append(parts, "…")
			break
		}
		parts = append(parts, fmt.Sprintf("%d %s", e.n, e.t))
	}
	return strings.Join(parts, ", ")
}
