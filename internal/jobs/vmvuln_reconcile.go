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
	"github.com/vulngraph/vulngraph/internal/app/supersede"
	purlpkg "github.com/vulngraph/vulngraph/internal/purl"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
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
//   - a fleet with a live member whose inventory is unknown: absence there
//     means "not observed", not "patched" — withheld, even when the members
//     the finding names were deleted: the unknown member may run the package;
//   - a fleet with no live member: resource_gone when every member is gone
//     (goneFleets), when the sync recorded the deletion of every member the
//     finding names, none still listed and each after its last sighting
//     (membersDeleted: inventory retirement's proof, which outlives the
//     retired asset rows — a quiet listed sibling does not hold it open), or
//     when no listed VM maps to the fleet any more and the finding was last
//     observed before the absence fallback; a fleet that merely stopped being
//     collected is withheld;
//   - a live, inventoried fleet that runs the package under its release-scoped
//     purl (re-keyed, rekeyedTo): withdrawn once the finding the fleet raised
//     there is carried (its supersession recorded); if it raised none there,
//     it takes its package finding's reason like a fleet still running it;
//   - a live, inventoried fleet that no longer runs the purl: fixed when its
//     members run the same package at a NEWER version (versionNewer, the
//     release qualifier aside) that does not still carry the same CVE, else
//     resource_gone (removed, or upgraded to a version still vulnerable);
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
	var rekeyed []supersede.Pair
	rekeyedFinding := map[string]finding.Finding{}
	for _, id := range ids {
		f := open[id]
		if current[id] {
			continue
		}
		fleet := f.Metadata["fleet_kind"] + ":" + f.Metadata["fleet_id"]
		switch {
		case run.unknownFleets[fleet]:
		case !run.liveFleets[fleet]:
			unlisted := !run.listedFleets[fleet]
			if run.goneFleets[fleet] || (unlisted && agedOut(f, now)) || membersDeleted(f, run) {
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
			if succ := rekeyedTo(purl, purls); len(succ) > 0 {
				raised := false
				for _, q := range succ {
					if next := dbutil.DeterministicID("vm-fleet", f.CheckID, q, fleet); current[next] {
						rekeyed = append(rekeyed, supersede.Pair{OldID: f.ID, NewID: next})
						raised = true
					}
				}
				rekeyedFinding[f.ID] = f
				if !raised {
					stillRun = append(stillRun, f)
				}
				continue
			}
			reason := finding.ReasonResourceGone
			if !stillVulnerable[fleet+"\x00"+f.CheckID] && upgradedTo(purl, purls) {
				reason = finding.ReasonFixed
			}
			byReason[reason] = append(byReason[reason], f)
		}
	}
	withdrawn, err := w.carriedRekeys(ctx, rekeyed)
	if err != nil {
		return 0, fmt.Errorf("reconcile: %w", err)
	}
	for id := range withdrawn {
		byReason[finding.ReasonWithdrawn] = append(byReason[finding.ReasonWithdrawn], rekeyedFinding[id])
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
		sort.Slice(byReason[r], func(i, j int) bool { return byReason[r][i].ID < byReason[r][j].ID })
		if err := w.findings.Resolve(ctx, byReason[r], r); err != nil {
			return resolved, fmt.Errorf("reconcile: resolve %s: %w", r, err)
		}
		resolved += len(byReason[r])
	}
	return resolved, nil
}

// carriedRekeys returns the old fleet findings every pair of which is
// recorded: their human state is on the findings that replaced them, so
// they can be withdrawn. Without a carrier nothing is carried, so nothing is
// withdrawn.
func (w *VMVulnWorker) carriedRekeys(ctx context.Context, pairs []supersede.Pair) (map[string]bool, error) {
	out := map[string]bool{}
	if len(pairs) == 0 || w.rekey.carrier == nil {
		return out, nil
	}
	recorded, err := w.rekey.carrier.Recorded(ctx, pairs)
	if err != nil {
		return nil, fmt.Errorf("carriedRekeys: %w", err)
	}
	missing := map[string]bool{}
	for _, p := range pairs {
		if recorded[p] {
			out[p.OldID] = true
		} else {
			missing[p.OldID] = true
		}
	}
	for id := range missing {
		delete(out, id)
	}
	return out, nil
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
// NEWER version under its ecosystem's comparator (versionNewer). The release
// qualifier is set aside (upgradeKey): an upgrade that lands while the
// package's release joins its purl is still the same package upgraded.
func upgradedTo(purl string, purls map[string]bool) bool {
	key, version := upgradeKey(purl)
	for p := range purls {
		k, v := upgradeKey(p)
		if k != key {
			continue
		}
		if newer, ok := versionNewer(purlType(purl), version, v); ok && newer {
			return true
		}
	}
	return false
}

// rekeyedTo returns the release-scoped purls the fleet runs purl under: purl
// is a distribution package keyed before its release joined the purl, and the
// package did not leave. nil when purl is release-scoped already or the fleet
// runs no such purl.
func rekeyedTo(purl string, purls map[string]bool) []string {
	if _, qualified := purlpkg.WithoutDistro(purl); qualified {
		return nil
	}
	var out []string
	for p := range purls {
		if legacy, ok := purlpkg.WithoutDistro(p); ok && legacy == purl {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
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

// sweepRekeys carries the pairs this pass found whose predecessor is still an
// open fleet finding, whatever a by-id read concluded before: during a
// rolling deploy an old worker can write the predecessor after the new
// finding was marked as having none. A failure is logged; the reconcile then
// withholds the predecessor (carriedRekeys).
func (w *VMVulnWorker) sweepRekeys(ctx context.Context, open map[string]finding.Finding, found []finding.Finding) {
	listed := make(map[string]time.Time, len(open))
	for id, f := range open {
		listed[id] = firstSeenOf(f)
	}
	if _, err := w.rekey.sweep(ctx, pairsOf(found), listed); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("vm_vuln: supersessions unreadable; re-keyed fleet findings withheld this pass")
	}
}
