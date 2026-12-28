package jobs

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
)

// openFleetFindings reads every open vm_vuln finding, by id.
func (w *VMVulnWorker) openFleetFindings(ctx context.Context) (map[string]finding.Finding, error) {
	out := map[string]finding.Finding{}
	cursor := ""
	for {
		batch, err := w.findings.List(ctx, finding.Filter{Source: vmVulnSource, Limit: vmVulnPageLimit, Cursor: cursor})
		if err != nil {
			return nil, fmt.Errorf("openFleetFindings: %w", err)
		}
		for _, f := range batch {
			if !f.Resolved() {
				out[f.ID] = f
			}
		}
		if len(batch) < vmVulnPageLimit {
			return out, nil
		}
		cursor = finding.EncodeCursor(batch[len(batch)-1], false)
	}
}

// reconcile resolves open fleet findings this pass no longer produced. It never
// acts on an incomplete pass, and never without evidence:
//
//   - every member the finding names confirmed deleted (membersDeleted: the
//     sync recorded each deletion after the member's last sighting, and none
//     is still listed): resource_gone, whatever the rest of the fleet is.
//     The finding says the package runs on those members; the fleet's other
//     VMs never contributed to it (a member with an unknown inventory raises
//     nothing), so they cannot hold it open — they get their own finding if
//     they run the package;
//   - a fleet with a live member whose inventory is unknown: absence there
//     means "not observed", not "patched" — withheld;
//   - a fleet with no live member: resource_gone only when every member is
//     gone (goneFleets), or when no listed VM maps to the fleet any more and
//     either the sync recorded the deletion of every member the finding names,
//     none still listed and each after its last sighting (membersDeleted:
//     inventory retirement's proof, which outlives the retired asset rows),
//     or the finding was last observed before the absence
//     fallback; a fleet that merely stopped being collected is withheld;
//   - a live, inventoried fleet that no longer runs the purl: fixed when its
//     members run the same package at a NEWER version (versionNewer) that
//     does not still carry the same CVE, else resource_gone (removed, or
//     upgraded to a version still vulnerable);
//   - a live fleet still running the purl: the finding went unproduced because
//     its package finding is no longer open, so it takes that finding's reason
//     — except resource_gone, which contradicts a fleet running the package.
func (w *VMVulnWorker) reconcile(ctx context.Context, run vmVulnRun, open map[string]finding.Finding, seen fleetPackages, found []finding.Finding) (int, error) {
	if !run.complete {
		return 0, nil
	}
	current := make(map[string]bool, len(found))
	// stillVulnerable: a fleet × check this pass reproduced on some purl — an
	// upgrade that still carries the CVE did not fix it.
	stillVulnerable := map[string]bool{}
	for _, f := range found {
		current[f.ID] = true
		stillVulnerable[f.Metadata["fleet_kind"]+":"+f.Metadata["fleet_id"]+"\x00"+f.CheckID] = true
	}
	ids := make([]string, 0, len(open))
	for id := range open {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	now := time.Now()
	byReason := map[finding.ResolutionReason][]finding.Finding{}
	var stillRun []finding.Finding
	for _, id := range ids {
		f := open[id]
		if current[id] {
			continue
		}
		fleet := f.Metadata["fleet_kind"] + ":" + f.Metadata["fleet_id"]
		switch {
		case membersDeleted(f, run):
			byReason[finding.ReasonResourceGone] = append(byReason[finding.ReasonResourceGone], f)
		case run.unknownFleets[fleet]:
		case !run.liveFleets[fleet]:
			unlisted := !run.listedFleets[fleet]
			if run.goneFleets[fleet] || (unlisted && agedOut(f, now)) {
				byReason[finding.ReasonResourceGone] = append(byReason[finding.ReasonResourceGone], f)
			}
		default:
			purl := f.Metadata["purl"]
			if purl == "" {
				continue // nothing to compare against — withheld
			}
			purls := seen[fleetPurlKey(fleet, purl)]
			if purls[purl] {
				stillRun = append(stillRun, f)
				continue
			}
			reason := finding.ReasonResourceGone
			switch {
			case rekeyedTo(purl, purls):
				reason = finding.ReasonWithdrawn
			case !stillVulnerable[fleet+"\x00"+f.CheckID] && upgradedTo(purl, purls):
				reason = finding.ReasonFixed
			}
			byReason[reason] = append(byReason[reason], f)
		}
	}
	mirrored, err := w.packageReasons(ctx, stillRun)
	if err != nil {
		return 0, fmt.Errorf("reconcile: %w", err)
	}
	for _, f := range stillRun {
		if r, ok := mirrored[f.Metadata["package_finding_id"]]; ok {
			byReason[r] = append(byReason[r], f)
		}
	}

	reasons := make([]finding.ResolutionReason, 0, len(byReason))
	for r := range byReason {
		reasons = append(reasons, r)
	}
	sort.Slice(reasons, func(i, j int) bool { return reasons[i] < reasons[j] })
	resolved := 0
	for _, r := range reasons {
		if err := w.findings.Resolve(ctx, byReason[r], r); err != nil {
			return resolved, fmt.Errorf("reconcile: resolve %s: %w", r, err)
		}
		resolved += len(byReason[r])
	}
	return resolved, nil
}

// findingMembers is the member instances a fleet finding names, and whether
// that list is all of them: past maxAffectedIDs only the count is complete.
func findingMembers(f finding.Finding) ([]string, bool) {
	var ids []string
	for _, id := range strings.Split(f.Metadata["affected_instance_ids"], ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	count, err := strconv.Atoi(f.Metadata["affected_instances"])
	return ids, err == nil && count > 0 && count == len(ids)
}

// membersDeleted reports whether the sync recorded the deletion of every
// member the finding names, each after that member's last observation
// (assetGone's rule). A member still listed, under any fleet key, is not
// gone: deletedMembers holds no listed member (unlistedMemberDeletions reads
// none for a finding naming one). An unlisted member's row was retired, so
// its last sighting is bounded by the finding instead: the finding was last recorded while the member was
// live, at most vmLiveWindow after the member was last seen, so a deletion at
// or before that point is older than a sighting and proves nothing. A list
// cut at maxAffectedIDs, an empty one, an unknown last record, or a member
// whose deletion read failed or found nothing proves nothing either.
func membersDeleted(f finding.Finding, run vmVulnRun) bool {
	ids, complete := findingMembers(f)
	if !complete || f.LastRecordedAt.Year() <= 2000 {
		return false
	}
	seenBy := f.LastRecordedAt.Add(-vmLiveWindow)
	for _, id := range ids {
		if !run.deletedMembers[id].After(seenBy) {
			return false
		}
	}
	return true
}

// unlistedMemberDeletions reads the recorded deletions of the members named
// by open findings none of whose named members is listed any more: the asset
// rows of a retired instance are gone, so this record is the evidence left.
// The fleet itself may still be listed — another instance launched from the
// same AMI, a replacement in the same group — which is why the read is keyed
// on the members, not the fleet. A failed batch leaves its members without a
// record (assetDeletions), so their findings stay open.
func (w *VMVulnWorker) unlistedMemberDeletions(ctx context.Context, run vmVulnRun, open map[string]finding.Finding) map[string]time.Time {
	if !run.complete {
		return nil
	}
	seen := map[string]bool{}
	var ids []string
	for _, f := range open {
		members, complete := findingMembers(f)
		if !complete || slices.ContainsFunc(members, func(id string) bool { return run.listedVMs[id] }) {
			continue
		}
		for _, id := range members {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	sort.Strings(ids)
	deleted, _ := assetDeletions(ctx, w.deletions, ids)
	return deleted
}

// upgradedTo reports whether any of purls is the same package as purl at a
// NEWER version under its ecosystem's comparator (versionNewer).
func upgradedTo(purl string, purls map[string]bool) bool {
	key, version := purlParts(purl)
	for p := range purls {
		k, v := purlParts(p)
		if k != key {
			continue
		}
		if newer, ok := versionNewer(purlType(purl), version, v); ok && newer {
			return true
		}
	}
	return false
}

// rekeyedTo reports whether purl is a distribution package keyed before its
// release joined the purl, and the fleet runs it now under the release-scoped
// purl: the package did not leave. Its findings are raised on that purl, so
// the old finding is withdrawn — neither removed nor fixed.
func rekeyedTo(purl string, purls map[string]bool) bool {
	if _, qualified := pkginventory.WithoutDistro(purl); qualified {
		return false
	}
	for p := range purls {
		if legacy, ok := pkginventory.WithoutDistro(p); ok && legacy == purl {
			return true
		}
	}
	return false
}

// packageReasons returns, by package finding id, the resolution reason of each
// RESOLVED package finding the given fleet findings derive from — the reason a
// fleet still running the package inherits. resource_gone is left out: the
// fleet running the package contradicts it, so the fleet finding is withheld.
func (w *VMVulnWorker) packageReasons(ctx context.Context, fleetFindings []finding.Finding) (map[string]finding.ResolutionReason, error) {
	out := map[string]finding.ResolutionReason{}
	want := map[string]bool{}
	purlSet := map[string]bool{}
	var purls []string
	for _, f := range fleetFindings {
		want[f.Metadata["package_finding_id"]] = true
		if p := f.Metadata["purl"]; !purlSet[p] {
			purlSet[p] = true
			purls = append(purls, p)
		}
	}
	sort.Strings(purls)
	for start := 0; start < len(purls); start += vmPurlBatch {
		rows, err := w.findings.ByResourceIDs(ctx, purls[start:min(start+vmPurlBatch, len(purls))])
		if err != nil {
			return nil, fmt.Errorf("packageReasons: %w", err)
		}
		for _, p := range rows {
			if want[p.ID] && p.Resolved() && p.ResolutionReason.Valid() && p.ResolutionReason != finding.ReasonResourceGone {
				out[p.ID] = p.ResolutionReason
			}
		}
	}
	return out, nil
}
