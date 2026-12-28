package jobs

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/supersede"
	"github.com/vulngraph/vulngraph/internal/distro"
	purlpkg "github.com/vulngraph/vulngraph/internal/purl"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// When a re-keyed predecessor may be withdrawn (ADR 057). Never before its
// successors stand: each release-scoped node that replaced it must have had
// its advisories read in full this run, and every open finding it raised for
// the same check must have the predecessor's state carried (its supersession
// recorded). A release-scoped node that raised no finding for the check was
// read and is not affected on its release, so it needs no carry. A
// predecessor that does not qualify stays open: withdrawing it early would
// strand its suppression and verdict, or close a CVE a host still runs.

// successorsOf indexes the live release-scoped purls by the purl they were
// keyed by before their release joined it.
func successorsOf(ids map[string]bool) map[string][]string {
	out := map[string][]string{}
	for id := range ids {
		if legacy, ok := purlpkg.WithoutDistro(id); ok {
			out[legacy] = append(out[legacy], id)
		}
	}
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}

// splitRekeyed takes, from the departures about to resolve resource_gone,
// those on a package that did not leave at all: a distribution package keyed
// before its release joined the purl, whose release-scoped node is live in
// inv. They are never resource_gone (the package was not removed) and never
// fixed; withdrawableRekeys decides when they are withdrawn, and until then
// they stay open.
func splitRekeyed(gone []finding.Finding, inv packageInventory) (rekeyed, rest []finding.Finding) {
	if len(gone) == 0 {
		return nil, nil
	}
	succ := successorsOf(inv.ids)
	for _, f := range gone {
		if _, qualified := purlpkg.WithoutDistro(f.ResourceID); !qualified && len(succ[f.ResourceID]) > 0 {
			rekeyed = append(rekeyed, f)
			continue
		}
		rest = append(rest, f)
	}
	return rekeyed, rest
}

// withdrawableRekeys returns the candidates whose successors stand: every
// successor node read for the candidate (read), and every open successor
// finding for the same check carried (carried). listed holds the open
// finding ids.
func withdrawableRekeys(candidates []finding.Finding, succ map[string][]string, read func(f finding.Finding, q string) bool,
	listed map[string]time.Time, carried map[supersede.Pair]bool) []finding.Finding {
	var out []finding.Finding
	for _, f := range candidates {
		ok := true
		for _, q := range succ[f.ResourceID] {
			if !read(f, q) {
				ok = false
				break
			}
			next := dbutil.DeterministicID(f.CheckID, q)
			if _, open := listed[next]; open && !carried[supersede.Pair{OldID: f.ID, NewID: next}] {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, f)
		}
	}
	return out
}

// rekeyRead is when refresh_osv counts a successor node as read for a
// predecessor's withdrawal:
//   - its advisories were read in full this run (not unverified);
//   - or it is a source-keyed node with no source name (dpkg through SSM or
//     OS Config), which is unverified on every run, and this run answered it
//     with the same binary-name question that raised the predecessor
//     (raisedByQuery): the answer is a lower bound, but it is the whole
//     answer to that question, so the predecessor's finding is the new one's
//     if it still stands;
//   - or, failing both, the successor was asked at all (this run or under a
//     stamp) and the predecessor was last observed before the absence
//     fallback: nothing is left to judge it by, and withheld findings are
//     bounded, never held open forever.
type rekeyRead struct {
	inv       packageInventory
	unsourced map[string]unsourcedQuestion
	asked     map[string]bool
}

func (r rekeyRead) read(f finding.Finding, q string) bool {
	if !r.inv.ids[q] {
		return false
	}
	if !r.inv.unverified[q] {
		return true
	}
	if question := r.unsourced[q]; question.asked != "" && raisedByQuery(f, question) {
		return true
	}
	return r.asked[q] && agedOut(f, time.Now())
}

// rekeyWithdrawals is refresh_osv's half: the departed re-keyed predecessors
// whose successors stand, and the findings on a live release-less node once,
// in addition, nothing on a read release still runs that node (the node a
// lost-release image shared with real-release images keeps its findings for
// those images until each is re-read onto its release-scoped node).
func (w *OSVWorker) rekeyWithdrawals(ctx context.Context, inv packageInventory, r rekeyRead, departed, unknownRelease []finding.Finding,
	listed map[string]time.Time, carried map[supersede.Pair]bool) []finding.Finding {
	succ := successorsOf(inv.ids)
	read := r.read
	out := withdrawableRekeys(departed, succ, read, listed, carried)
	if len(unknownRelease) == 0 {
		return out
	}
	purls := map[string]bool{}
	for _, f := range unknownRelease {
		purls[f.ResourceID] = true
	}
	onlyUnknown := w.runnersReleaseUnknown(ctx, purls)
	var eligible []finding.Finding
	for _, f := range unknownRelease {
		if onlyUnknown[f.ResourceID] {
			eligible = append(eligible, f)
		}
	}
	return append(out, withdrawableRekeys(eligible, succ, read, listed, carried)...)
}

// runnersReleaseUnknown reports, per package, whether every runner still
// running it (its edge not superseded by a later read) is proven to have no
// readable release: an image whose OS coverage finding is open on a
// release-less ecosystem, or a VM whose package ecosystem is release-less.
// Any other runner, or one whose evidence could not be read, is not proven,
// and the package's findings stay.
func (w *OSVWorker) runnersReleaseUnknown(ctx context.Context, purls map[string]bool) map[string]bool {
	out := map[string]bool{}
	d := w.departures
	if !d.wired() || w.rekey.findings == nil || len(purls) == 0 {
		return out
	}
	logger := log.FromContext(ctx)
	ids := make([]string, 0, len(purls))
	for p := range purls {
		ids = append(ids, p)
	}
	sort.Strings(ids)
	runners := map[string][]asset.PackageRunner{}
	for start := 0; start < len(ids); start += departureBatch {
		rs, err := d.assets.PackageRunners(ctx, ids[start:min(start+departureBatch, len(ids))])
		if err != nil {
			logger.Warn().Err(err).Msg("osv: runners of release-less packages unreadable; their findings stay")
			return out
		}
		for _, r := range rs {
			if !superseded(r) {
				runners[r.PackageID] = append(runners[r.PackageID], r)
			}
		}
	}
	unknown, ok := w.releaseUnknownRunners(ctx, runners)
	if !ok {
		return out
	}
	for _, p := range ids {
		rs := runners[p]
		all := len(rs) > 0
		for _, r := range rs {
			all = all && unknown[r.RunnerID]
		}
		out[p] = all
	}
	return out
}

// releaseUnknownRunners reads which runners have no readable release. ok is
// false when the evidence could not be read.
func (w *OSVWorker) releaseUnknownRunners(ctx context.Context, runners map[string][]asset.PackageRunner) (map[string]bool, bool) {
	seen := map[string]bool{}
	var ids, coverage []string
	coverageOf := map[string]string{} // coverage finding id → image id
	for _, rs := range runners {
		for _, r := range rs {
			if seen[r.RunnerID] {
				continue
			}
			seen[r.RunnerID] = true
			ids = append(ids, r.RunnerID)
			if digest, isImage := strings.CutPrefix(r.RunnerID, "image/"); isImage && r.RunnerType == "container_image" {
				id := imagevuln.OSCoverageFindingID(digest)
				coverage = append(coverage, id)
				coverageOf[id] = r.RunnerID
			}
		}
	}
	sort.Strings(ids)
	sort.Strings(coverage)
	logger := log.FromContext(ctx)
	out := map[string]bool{}
	for start := 0; start < len(ids); start += departureBatch {
		rows, err := w.departures.assets.ByIDs(ctx, ids[start:min(start+departureBatch, len(ids))])
		if err != nil {
			logger.Warn().Err(err).Msg("osv: runner rows unreadable; release-less findings stay")
			return nil, false
		}
		for _, a := range rows {
			if asset.IsPackageHost(a.Type) && distro.ReleaseUnknown(a.Metadata[asset.MetaPackageEcosystem]) {
				out[a.ID] = true
			}
		}
	}
	for start := 0; start < len(coverage); start += departureBatch {
		rows, err := w.rekey.findings.ByIDs(ctx, coverage[start:min(start+departureBatch, len(coverage))])
		if err != nil {
			logger.Warn().Err(err).Msg("osv: image coverage findings unreadable; release-less findings stay")
			return nil, false
		}
		for _, f := range rows {
			if !f.Resolved() && distro.ReleaseUnknown(f.Metadata[asset.MetaPackageEcosystem]) {
				out[coverageOf[f.ID]] = true
			}
		}
	}
	return out, true
}
