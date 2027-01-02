package jobs

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/supersede"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	"github.com/vulngraph/vulngraph/internal/distro"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// osvRescanAfter is how long before a previously-scanned package is eligible
// for re-scanning. Weekly is long enough to catch newly-published advisories
// without hammering OSV with the whole inventory on every daily run.
const osvRescanAfter = 7 * 24 * time.Hour

// osvReconcilePageLimit paginates the open-supply_chain scan in the reconcile
// pass at List's max page size (same reason as kevListPageLimit).
const osvReconcilePageLimit = 200

// OSVQuerier resolves package versions to the advisories affecting them.
// *osv.Client implements it; tests fake it.
type OSVQuerier interface {
	// QueryEach hands fn each package's advisories once they are read, with
	// whether its read was incomplete this run (a lower bound — the reconcile
	// must not resolve findings on those, since an absent advisory may be a
	// transient miss rather than a withdrawal). No advisory is dispatched
	// after readBy; the packages left waiting are answered incomplete.
	QueryEach(ctx context.Context, pkgs []osv.Package, readBy time.Time, fn func(osv.Answer) error) error
	// Known returns the packages OSV names in any advisory at any version: an
	// empty answer at a version is clean only for a name OSV knows.
	Known(ctx context.Context, pkgs []osv.Package) (map[osv.Package]bool, error)
}

// PackageStore is the slice of the asset service the advisory jobs need: one
// pass over the live package inventory, a page at a time (a full-row
// aggregation of a large inventory OOMs under ClickHouse's per-query limit).
type PackageStore interface {
	ScanLivePackages(ctx context.Context, fn func([]asset.PackageCoord) error) (asset.PackageScan, error)
}

// RefreshOSVArgs sweeps the package inventory through OSV and records one
// supply-chain finding per affected package×advisory.
type RefreshOSVArgs struct {
	// Prompt marks the follow-up a sync that wrote new packages asks for
	// (osv_prompt.go): it is unique per advisoryMatchDelay period, not while
	// another run is in progress, so a run already going does not swallow it.
	Prompt bool `json:"prompt,omitempty"`
}

func (RefreshOSVArgs) Kind() string { return "refresh_osv" }

// InsertOpts puts the refresh on the advisories lane (queueAdvisories): a
// whole-inventory pass of up to 45 minutes, which on the enrich lane was
// deferred behind a re-score wave for hours. Singleton with 3 attempts (periodicSingletonOpts): the Postgres scan
// cursor makes a retry resume rather than restart, and the daily tick is the
// retry past that.
func (RefreshOSVArgs) InsertOpts() river.InsertOpts {
	return periodicSingletonOpts(queueAdvisories, 3)
}

// Timeout overrides River's default 1-minute timeout. A full first-run scan of
// a large package inventory (many OSV batches + advisory hydration) can take a
// long time. Incremental daily runs are far faster — only packages outside
// osvRescanAfter are queried.
func (OSVWorker) Timeout(_ *river.Job[RefreshOSVArgs]) time.Duration {
	return 45 * time.Minute
}

// OSVWorker queries OSV for every package asset and records the findings.
type OSVWorker struct {
	river.WorkerDefaults[RefreshOSVArgs]
	querier  OSVQuerier
	assets   PackageStore
	findings FindingStore
	pool     *pgxpool.Pool
	// scanned is the osv_scanned_packages stamp table; nil reads it through
	// pool (stamps), and with no pool either the job keeps no stamps.
	scanned scannedStore
	// departures reads the evidence a package that left the inventory is
	// judged on (package_departure.go). A missing reader proves nothing: no
	// departure resolves except by aging out.
	departures departureReaders
	// rekey carries a re-keyed finding's human state (rekey_carry.go).
	rekey rekeyCarry
}

func (w *OSVWorker) Work(ctx context.Context, job *river.Job[RefreshOSVArgs]) error {
	readBy := osvReadBy(ctx)
	// Nil querier: the feed is switched off (INTEL_OSV_DISABLED / OFFLINE_MODE)
	// and the periodic is not scheduled; a stray job completes as a no-op.
	if w.querier == nil {
		log.FromContext(ctx).Debug().Msg("osv: feed disabled — skipping refresh")
		return nil
	}
	// Load packages already scanned within the rescan window, with when — skip
	// those unless a purl mapping to one appeared after its scan. Without a
	// stamp table (unit tests) skip the optimisation.
	// One refresh at a time: a prompt follow-up waits for a run in progress.
	release, err := w.serialize(ctx, job)
	if err != nil || release == nil {
		return err
	}
	defer release()
	alreadyScanned := map[osv.Package]time.Time{}
	q := w.stamps()
	if q != nil {
		recentRows, err := q.GetScannedPackagesSince(ctx, time.Now().Add(-osvRescanAfter))
		if err != nil {
			return fmt.Errorf("Work: load scanned packages: %w", err)
		}
		for _, r := range recentRows {
			alreadyScanned[osv.Package{Ecosystem: r.Ecosystem, Name: r.Name, Version: r.Version}] = r.ScannedAt
		}
	}

	// Page through the package inventory, skipping recently-scanned ones.
	// live tracks every valid package seen this run regardless of scan
	// recency — used below to prune osv_scanned_packages rows for packages
	// that no longer exist (see DeleteOrphanedScannedPackages).
	//
	// purlFor is one-to-many: source-keyed distributions are queried by source
	// package at the source version (distro.AdvisoryQuery), so libssl3 and
	// openssl at one version are ONE query whose advisories land on both
	// binaries' nodes.
	//
	// unsourced holds the purls of source-keyed packages whose node carries no
	// source name (dpkg via SSM, GCP OS Config — or an image-scanned node last
	// rewritten by one of those). They are asked by binary name, or by the
	// source an Ubuntu backported kernel's version names
	// (distro.UbuntuKernelSource). Either matches only some of the source's
	// binaries, so the answer is a lower bound: the reconcile reads an absence
	// there as a fix only for a finding that same question raised.
	//
	// held keeps the purls of recently-scanned packages until the pass is
	// over: one first seen after its package's scan (a new binary under an
	// already-scanned source, a new image shipping a scanned version) puts the
	// whole package back in the scan now rather than up to osvRescanAfter later.
	// It keeps only what a rescan queues (id, binary name, unsourced), never
	// the coordinate's metadata map: it spans most of the inventory.
	//
	// stampedRemaps holds the held purls of remapped kernels (asked by
	// distro.UbuntuKernelSource) that are not rescanned: their stamp says the
	// new question was answered in full and its findings recorded, so a
	// finding the replaced binary-name question raised is withdrawn on any
	// run, not only the one that first asked the new question. That holds only
	// for a purl the stamping run saw, so a remapped purl whose first sighting
	// is unknown is rescanned instead: withdrawn under a stamp that never
	// recorded the new question's findings on it, it would read clean.
	live := make(map[osv.Package]bool)
	var inv packageInventory
	purlFor := make(map[osv.Package][]string)
	binaryName := map[string]string{}
	// unsourced maps each such purl to its binary's own name.
	unsourced := map[string]string{}
	unserved := map[string]int{}
	held := map[osv.Package][]heldPurl{}
	// unverified: purls this job holds no complete advisory read for — not
	// queryable here, asked by binary name, or incomplete this run. An upgrade
	// onto one is not claimed as a fix (resolveDepartures) until it is read.
	unverified := map[string]bool{}
	// releaseUnknown: distribution packages whose release was not read
	// (distro.ReleaseUnknown), by purl.
	releaseUnknown := map[string]bool{}
	// A rejected constraint is not a checked version. Withdraw its old matches
	// without stamping it or claiming a package upgrade fixed them.
	nonExact := map[string]bool{}
	securityHolders := map[string]bool{}
	// asked: the live purls refresh_osv has ever asked about, this run or
	// under a stamp (the re-key withdrawal's aged-out fallback).
	asked := map[string]bool{}
	rescan := map[osv.Package]bool{}
	queue := func(p osv.Package, h heldPurl) {
		asked[h.id] = true
		purlFor[p] = append(purlFor[p], h.id)
		binaryName[h.id] = h.binary
		if h.unsourced {
			unsourced[h.id] = h.binary
		}
	}
	scan, err := w.assets.ScanLivePackages(ctx, func(coords []asset.PackageCoord) error {
		for _, a := range coords {
			eco := a.Metadata["ecosystem"]
			p, state := osv.QueryFor(a.Metadata)
			if osv.IsNPMSecurityHolder(p.Ecosystem, p.Version) {
				securityHolders[a.ID] = true
			}
			if state == asset.AdvisoryNotCheckable {
				installed := osv.Package{Ecosystem: eco, Name: a.Metadata["package"], Version: a.Metadata["version"]}
				if installed.Ecosystem != "" && installed.Name != "" && installed.Version != "" && installed.Version != "0.0.0" && !osv.ExactVersion(installed) {
					nonExact[a.ID] = true
				}
				// 0.0.0 is GitHub's placeholder for indirect deps with no pinned version —
				// OSV can't match without a real version, so skip rather than burn quota.
				unverified[a.ID] = true
				continue
			}
			if state == asset.AdvisoryReleaseUnknown {
				// Never asked: the release-less ecosystem is every release's
				// advisories at once. What an earlier run raised on it is
				// withdrawn by the reconcile (reconcileScope.releaseUnknown).
				unverified[a.ID] = true
				releaseUnknown[a.ID] = true
				continue
			}
			if state == asset.AdvisoryOtherFeed {
				// Amazon Linux / Oracle Linux are matched by the distro advisory
				// feeds (distro_advisories.go); CentOS by nothing. Counted, never
				// sent: one such query fails OSV's whole batch.
				family, _, _ := strings.Cut(eco, ":")
				unserved[family]++
				unverified[a.ID] = true
				continue
			}
			live[p] = true
			f, keyed := distro.FamilyOf(eco)
			h := heldPurl{id: a.ID, binary: a.Metadata["package"],
				unsourced: keyed && f.SourceKeyed && a.Metadata[pkginventory.MetaSourcePackage] == ""}
			if h.unsourced {
				unverified[a.ID] = true // its advisory read is a lower bound
			}
			if scannedAt, ok := alreadyScanned[p]; ok {
				held[p] = append(held[p], h)
				asked[a.ID] = true
				// A zero FirstSeen is unknown: keep the skip rather than rescan
				// every node without one on every run, except for a remapped
				// kernel (stampedRemaps).
				if (!a.FirstSeen.IsZero() && a.FirstSeen.After(scannedAt)) || (a.FirstSeen.IsZero() && remapped(p, h)) {
					rescan[p] = true
				}
				continue
			}
			queue(p, h)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("Work: list packages: %w", err)
	}
	inv = packageInventory{ids: scan.LiveIDs, listedAt: scan.ListedAt, unverified: unverified}
	for p := range rescan {
		for _, h := range held[p] {
			queue(p, h)
		}
	}
	stampedRemaps := map[string]unsourcedQuestion{}
	for p, hs := range held {
		if rescan[p] {
			continue
		}
		for _, h := range hs {
			if remapped(p, h) {
				stampedRemaps[h.id] = unsourcedQuestion{asked: p.Name, binary: h.binary}
			}
		}
	}
	held = nil

	logger := log.FromContext(ctx)
	if len(unserved) > 0 {
		logger.Info().Interface("packages_by_family", unserved).
			Msg("osv refresh: packages on ecosystems OSV does not serve skipped (distro advisory feeds or no source)")
	}

	// The full pagination above completed without error, so `live` is a
	// trustworthy snapshot of the current inventory — prune every
	// osv_scanned_packages row for a package no longer in it (an image rebuild
	// that bumped a version, or nothing running it any more). Left alone, such
	// a row is never re-queried and never ages out, permanently depressing the
	// oldest-scan gauge; and a package that left the inventory has its
	// findings resolved as resource_gone below, so if it comes back it must be
	// re-queried on the next run to reopen them, not skipped as recently
	// scanned.
	if q != nil {
		ecosystems := make([]string, 0, len(live))
		names := make([]string, 0, len(live))
		versions := make([]string, 0, len(live))
		for p := range live {
			ecosystems = append(ecosystems, p.Ecosystem)
			names = append(names, p.Name)
			versions = append(versions, p.Version)
		}
		pruned, err := q.DeleteOrphanedScannedPackages(ctx, sqlcgen.DeleteOrphanedScannedPackagesParams{
			Cutoff:     inv.listedAt,
			Ecosystems: ecosystems,
			Names:      names,
			Versions:   versions,
		})
		if err != nil {
			// Non-fatal: worst case a stale row lingers one more cycle.
			logger.Warn().Err(err).Msg("osv: failed to prune orphaned scanned packages")
		} else if pruned > 0 {
			logger.Info().Int64("pruned", pruned).Msg("osv: pruned orphaned scanned-package rows")
		}
	}

	pkgs := make([]osv.Package, 0, len(purlFor))
	for p := range purlFor {
		pkgs = append(pkgs, p)
	}
	// QueryEach sheds the packages last in this order first if its memory cap
	// is ever reached; a fresh order each run means none is shed every run.
	rand.Shuffle(len(pkgs), func(i, j int) { pkgs[i], pkgs[j] = pkgs[j], pkgs[i] })

	logger.Info().
		Int("total_scanned", len(alreadyScanned)).
		Int("new_to_scan", len(pkgs)).
		Msg("osv refresh: incremental scan")

	if len(pkgs) == 0 {
		logger.Info().Msg("osv refresh: nothing new to scan")
		// Still reconcile packages that left the inventory, and still regroup:
		// VM inventories change between refreshes even when no package needed
		// a fresh advisory lookup.
		err := w.reconcile(ctx, inv, reconcileScope{stampedRemaps: stampedRemaps, releaseUnknown: releaseUnknown, asked: asked, nonExact: nonExact, securityHolders: securityHolders}, nil)
		enqueueVMVuln(ctx)
		enqueueBaseImages(ctx)
		if err != nil {
			return fmt.Errorf("Work: %w", err)
		}
		return nil
	}

	pass, err := w.queryAndRecord(ctx, pkgs, readBy, purlFor, binaryName, unsourced)
	if err != nil {
		return fmt.Errorf("Work: %w", err)
	}
	incomplete := pass.incomplete
	for p := range incomplete {
		for _, purl := range purlFor[p] {
			unverified[purl] = true
		}
	}

	// Reconcile: a package re-scanned this run whose advisory was
	// withdrawn or patched no longer appears in `found`, so its previously-open
	// supply_chain finding must resolve — otherwise a fixed CVE dangles until the
	// 365d TTL. Scoped to purls actually scanned this run (the incremental scan
	// skips recently-scanned packages, so a finding on a NOT-scanned purl is left
	// untouched — absence there means "not re-checked", not "resolved").
	if len(unsourced) > 0 {
		logger.Info().Int("packages", len(unsourced)).
			Msg("osv refresh: source-keyed distro packages without a source name (asked by binary name or inferred kernel source) — lower bound; only findings raised by that same question are reconciled")
	}
	scope := reconcileScope{purlFor: purlFor, incomplete: incomplete, unsourced: unsourced, stampedRemaps: stampedRemaps, releaseUnknown: releaseUnknown, asked: asked, nonExact: nonExact, securityHolders: securityHolders}
	if err := w.reconcile(ctx, inv, scope, pass.recorded); err != nil {
		// Nothing is stamped: the stamp skips a package for osvRescanAfter, so
		// a reconcile lost after it would leave its withdrawn advisories open
		// for a week. Unstamped, the next run asks again and reconciles again.
		enqueueVMVuln(ctx)
		enqueueBaseImages(ctx)
		return fmt.Errorf("Work: %w", err)
	}
	w.markScanned(ctx, pkgs, incomplete)

	logger.Info().
		Int("scanned", len(pkgs)).
		Int("findings", pass.findings).
		Msg("osv inventory refreshed")
	enqueueVMVuln(ctx)
	enqueueBaseImages(ctx)
	return osvRetryIncomplete(ctx, job, pass.hydrateIncomplete)
}

// markScanned stamps every fully-read package scanned — even ones with no
// findings — once its findings were recorded and reconciled (a failed write or
// reconcile returned before this, so a package is never stamped checked with
// its findings missing or its withdrawn ones still open), and never an
// incomplete one: the stamp skips it for osvRescanAfter, so a transient
// hydrate/paging failure would hide its advisories for a week rather than
// being retried on the next run.
func (w *OSVWorker) markScanned(ctx context.Context, pkgs []osv.Package, incomplete map[osv.Package]bool) {
	store := w.stamps()
	if store == nil {
		return
	}
	ecosystems := make([]string, 0, len(pkgs))
	names := make([]string, 0, len(pkgs))
	versions := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		if incomplete[p] {
			continue
		}
		ecosystems = append(ecosystems, p.Ecosystem)
		names = append(names, p.Name)
		versions = append(versions, p.Version)
	}
	if err := store.MarkPackagesScanned(ctx, sqlcgen.MarkPackagesScannedParams{
		Ecosystems: ecosystems,
		Names:      names,
		Versions:   versions,
	}); err != nil {
		// Non-fatal: worst case we re-scan these packages next run.
		log.FromContext(ctx).Warn().Err(err).Msg("osv: failed to mark packages scanned")
	}
}

// reconcileScope is what one run's answers can close: the packages asked this
// run (purlFor, minus incomplete), how each unsourced purl was asked, the
// stamped remapped kernels not asked this run (stampedRemaps), and the live
// packages whose release was not read (releaseUnknown).
type reconcileScope struct {
	purlFor         map[osv.Package][]string
	incomplete      map[osv.Package]bool
	unsourced       map[string]string
	stampedRemaps   map[string]unsourcedQuestion
	releaseUnknown  map[string]bool
	asked           map[string]bool
	nonExact        map[string]bool
	securityHolders map[string]bool
}

// reconcile runs reconcileSupplyChain and logs its outcome. A list or resolve
// error is returned: the caller then stamps nothing, so the packages are asked
// and reconciled again on the next run.
func (w *OSVWorker) reconcile(ctx context.Context, inv packageInventory, scope reconcileScope, recorded map[string]bool) error {
	start := time.Now()
	fixed, gone, err := w.reconcileSupplyChain(ctx, inv, scope, recorded)
	if err != nil {
		// The job's error alone reads like any failed refresh; this line says
		// the advisories were read and nothing was stamped, so the next run
		// asks the same packages again.
		log.FromContext(ctx).Error().Err(err).Bool("osv_reconcile_failed", true).Dur("duration", time.Since(start)).
			Msg("osv: supply-chain reconcile failed — no package stamped scanned")
		return fmt.Errorf("reconcile: %w", err)
	}
	// duration is what osvReconcileAllowance must cover.
	log.FromContext(ctx).Info().Int("fixed", fixed).Int("resource_gone", gone).Dur("duration", time.Since(start)).
		Msg("osv: supply-chain reconcile")
	return nil
}

// reconcileSupplyChain resolves open supply_chain findings two ways, never
// both on one finding:
//   - fixed: the package was re-scanned this run but no longer has the
//     matching advisory (patched/withdrawn);
//   - departed: the package has left the live inventory (inv.gone) and every
//     runner it had is accounted for (resolveDepartures) — fixed when it was
//     upgraded in place or within its lineage, else resource_gone, which is
//     not a remediation claim.
//
// A third way withdraws: a finding the binary-name question raised on a
// remapped kernel whose new question is stamped answered (stampedRemaps).
// The run that stamped it recorded every finding the new question raises,
// so one still carrying the old question was not raised by it. So is every
// finding on a live package whose release was not read (releaseUnknown), and
// a proven departure of a package re-keyed under its release (splitRekeyed).
//
// recorded holds the ids of the findings this run recorded. Returns the
// counts resolved.
func (w *OSVWorker) reconcileSupplyChain(ctx context.Context, inv packageInventory, scope reconcileScope, recorded map[string]bool) (fixed, gone int, err error) {
	purlFor, incomplete, unsourced := scope.purlFor, scope.incomplete, scope.unsourced
	// Only reconcile purls whose advisory set was FULLY read this run. A package
	// with an incomplete hydrate, or a source-keyed binary asked by its own name,
	// has a lower-bound `found`, so resolving its "missing" findings could close a
	// still-valid advisory — strictly worse than leaving it to dangle.
	//
	// A lower-bound answer is still the whole answer to its own question: a
	// finding THIS job provably raised from that same question (askedUnsourced,
	// raisedByQuery) and absent from it now is withdrawn — not fixed: nothing
	// on the resource changed, and the match may never have applied.
	scannedPurls := make(map[string]bool, len(purlFor))
	askedUnsourced := map[string]unsourcedQuestion{}
	for pkg, purls := range purlFor {
		if !incomplete[pkg] {
			for _, purl := range purls {
				if binary := unsourced[purl]; binary != "" {
					askedUnsourced[purl] = unsourcedQuestion{asked: pkg.Name, binary: binary}
				} else {
					scannedPurls[purl] = true
				}
			}
		}
	}
	var (
		toFix, toWithdraw, departed []finding.Finding
		cursor                      string
		// listed (open finding id → first detection) and successors find the
		// re-keyed pairs (rekeyCarry.sweep); unknownRelease holds the findings
		// on live packages whose release was not read.
		listed         = map[string]time.Time{}
		successors     []supersede.Pair
		unknownRelease []finding.Finding
	)
	for {
		batch, err := w.findings.List(ctx, finding.Filter{Source: "supply_chain", Limit: osvReconcilePageLimit, Cursor: cursor})
		if err != nil {
			return 0, 0, fmt.Errorf("reconcileSupplyChain: list: %w", err)
		}
		successors = append(successors, pairsOf(batch)...)
		for _, f := range batch {
			if f.Metadata["advisory_source"] == "nodejs" {
				continue // the runtime feed reconciles only after a successful fetch
			}
			listed[f.ID] = firstSeenOf(f)
			switch {
			case inv.gone(f):
				departed = append(departed, f)
			case f.ResourceType == "package" && (scope.nonExact[f.ResourceID] || scope.securityHolders[f.ResourceID] && osv.IsMalicious(f.CheckID)):
				toWithdraw = append(toWithdraw, f)
			// Only touch findings on packages we actually re-scanned this run; if
			// the advisory is gone from the fresh scan, close it.
			case scannedPurls[f.ResourceID] && !recorded[f.ID]:
				toFix = append(toFix, f)
			case askedUnsourced[f.ResourceID].asked != "" && !recorded[f.ID] && raisedByQuery(f, askedUnsourced[f.ResourceID]):
				toWithdraw = append(toWithdraw, f)
			case scope.stampedRemaps[f.ResourceID].asked != "" && !recorded[f.ID] && supersededQuestion(f, scope.stampedRemaps[f.ResourceID]):
				toWithdraw = append(toWithdraw, f)
			case scope.releaseUnknown[f.ResourceID] && f.ResourceType == "package":
				// Raised by matching the release-less ecosystem, or by a
				// release-scoped producer before the release joined the id
				// (which raises it again on its own node): either way no
				// release's advisories stand behind it on this node. Withdrawn
				// only once nothing on a read release runs the node
				// (rekeyWithdrawals).
				unknownRelease = append(unknownRelease, f)
			}
		}
		if len(batch) < osvReconcilePageLimit {
			break
		}
		cursor = finding.EncodeCursor(batch[len(batch)-1], false)
	}
	verified := func(purl string) bool { return inv.ids[purl] && !inv.unverified[purl] }
	upgraded, toGone := resolveDepartures(ctx, w.departures, "refresh_osv", departed, verified, time.Now())
	toFix = append(toFix, upgraded...)
	rekeyed, toGone := splitRekeyed(toGone, inv)
	// Before any predecessor is withdrawn, its human state is carried to every
	// open finding that supersedes it: the periodic half of the carry-over.
	// A predecessor whose carry is not recorded stays open.
	carried, err := w.rekey.sweep(ctx, successors, listed)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("osv: supersessions unreadable; no re-keyed finding withdrawn this run")
	} else {
		toWithdraw = append(toWithdraw, w.rekeyWithdrawals(ctx, inv, rekeyRead{inv: inv, unsourced: askedUnsourced, asked: scope.asked}, rekeyed, unknownRelease, listed, carried)...)
	}
	if err := w.findings.Resolve(ctx, toFix, finding.ReasonFixed); err != nil {
		return 0, 0, fmt.Errorf("reconcileSupplyChain: resolve fixed: %w", err)
	}
	if err := w.findings.Resolve(ctx, toWithdraw, finding.ReasonWithdrawn); err != nil {
		return len(toFix), 0, fmt.Errorf("reconcileSupplyChain: resolve withdrawn: %w", err)
	}
	if err := w.findings.Resolve(ctx, toGone, finding.ReasonResourceGone); err != nil {
		return len(toFix) + len(toWithdraw), 0, fmt.Errorf("reconcileSupplyChain: resolve gone: %w", err)
	}
	return len(toFix) + len(toWithdraw), len(toGone), nil
}

// packageInventory is one COMPLETE pass over the live package listing
// (asset.Service.ScanLivePackages): its live-id set and when it started. Built
// only once every page read without error — a listing that failed part-way
// returns before any reconcile, so a read error never resolves anything.
type packageInventory struct {
	ids      map[string]bool
	listedAt time.Time
	// unverified holds the live purls without a complete advisory read this
	// run (OSV refresh only; nil elsewhere).
	unverified map[string]bool
}

// heldPurl is what a rescan queues for one already-scanned purl.
type heldPurl struct {
	id, binary string
	unsourced  bool
}

// remapped reports whether h is an unsourced binary asked as p by another
// name: a backported kernel (distro.UbuntuKernelSource). A sourced binary
// asked by its source (libssl3 as openssl) is not one: its findings were
// always raised by the source question.
func remapped(p osv.Package, h heldPurl) bool {
	return h.unsourced && h.binary != p.Name
}

// scannedStore is the osv_scanned_packages stamp table. *sqlcgen.Queries
// implements it; tests fake it.
type scannedStore interface {
	GetScannedPackagesSince(ctx context.Context, cutoff time.Time) ([]sqlcgen.OsvScannedPackage, error)
	DeleteOrphanedScannedPackages(ctx context.Context, arg sqlcgen.DeleteOrphanedScannedPackagesParams) (int64, error)
	MarkPackagesScanned(ctx context.Context, arg sqlcgen.MarkPackagesScannedParams) error
}

// scannedStoreFor is the stamp table in pool, or nil without one.
func scannedStoreFor(pool *pgxpool.Pool) scannedStore {
	if pool == nil {
		return nil
	}
	return sqlcgen.New(pool)
}

// stamps returns the stamp table, or nil when the job keeps none. A worker
// built with a pool but no table (the integration tests) reads it from pool.
func (w *OSVWorker) stamps() scannedStore {
	if w.scanned != nil {
		return w.scanned
	}
	return scannedStoreFor(w.pool)
}

// gone reports whether f is a package finding whose package has left the live
// inventory — no fresh runs_package/depends_on edge points at it. That makes it
// a CANDIDATE only: a lapsed edge looks the same during a producer outage, so
// resolveDepartures decides on positive evidence (package_departure.go). A
// producer that observes the package again reopens it (RecordObserved clears
// ResolvedAt).
//
// Two degraded inputs are refused rather than read as "gone":
//   - an EMPTY inventory: zero live packages is what a broken producer
//     pipeline looks like too, and resolving the whole estate on it would turn
//     an outage into a mass closure;
//   - a finding observed AFTER the listing began: its producer saw the package
//     after this snapshot was taken (an image scan ingesting a new package
//     mid-run), so absence from the snapshot says nothing about it.
func (inv packageInventory) gone(f finding.Finding) bool {
	return len(inv.ids) > 0 &&
		f.ResourceType == "package" &&
		!inv.ids[f.ResourceID] &&
		f.LastRecordedAt.Before(inv.listedAt)
}

// OSVScanStaleness reads the Postgres half of the OSV scan-staleness gauge
// (internal/obs/metrics.go): how many packages osv_scanned_packages has ever
// recorded, and the oldest scanned_at among them. The ClickHouse half —
// current package-inventory size — comes separately from
// asset.Service.CountPackages; the two are combined by the caller
// (cmd/graph/worker_metrics.go) because they live in different stores.
//
// Mirrors QueueDepths' posture (obs.go): log and return zero-value on failure
// rather than propagating an error, so one failed metrics read never blocks a
// scrape.
func OSVScanStaleness(ctx context.Context, pool *pgxpool.Pool) (scannedCount int64, oldest time.Time, err error) {
	q := sqlcgen.New(pool)
	row, err := q.GetOSVScanStaleness(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("OSVScanStaleness: query failed — osv scan-staleness metrics skipped this scrape")
		return 0, time.Time{}, fmt.Errorf("OSVScanStaleness: %w", err)
	}
	if row.ScannedCount == 0 {
		return 0, time.Time{}, nil // nothing scanned yet — oldest is meaningless, not "epoch"
	}
	return row.ScannedCount, row.OldestScannedAt, nil
}

// advisoryQueryKey is the finding metadata naming the package this job asked
// OSV about when it raised the finding: the source package for a source-keyed
// node that carries one, else the binary's own name.
const advisoryQueryKey = "advisory_query"

// unsourcedQuestion is how an unsourced purl was asked this run: by asked,
// which is its binary's own name unless distro.UbuntuKernelSource named the
// source of a backported kernel.
type unsourcedQuestion struct{ asked, binary string }

// raisedByQuery reports whether this job provably raised f by asking q's
// question, or (for a remapped kernel) the binary-name question q replaces
// (supersededQuestion). A finding stamped with advisoryQueryKey says which
// question raised it. One written before the key existed is closed only on
// evidence it was raised by the binary's own name, never on the absence of
// other evidence: its fixed_package is the binary (this job sets
// fixed_package to the name it asked).
//
// Anything else stays open, a finding raised from the source name (libssl3
// asked as openssl) above all. The image scanner stamps origin on every
// finding it writes. The distro advisory feeds (distro_advisories.go) stamp
// no origin, but they cover Amazon Linux and Oracle Linux, which OSV does not
// serve, so their purls never reach this reconcile.
func raisedByQuery(f finding.Finding, q unsourcedQuestion) bool {
	if supersededQuestion(f, q) {
		return true
	}
	if asked, ok := f.Metadata[advisoryQueryKey]; ok {
		return asked == q.asked
	}
	if f.Metadata["origin"] != "" {
		return false
	}
	return f.Metadata["fixed_package"] == q.binary
}

// supersededQuestion reports whether f was raised by the binary-name question
// that q, a remapped kernel's source question, replaces: f is stamped with the
// binary's name, or this job wrote it before advisoryQueryKey existed (no
// origin), when an unsourced node could only ever be asked by its binary name.
// That question held the kernel against the release's own kernel source, so
// its findings never describe this kernel.
func supersededQuestion(f finding.Finding, q unsourcedQuestion) bool {
	if q.asked == q.binary {
		return false
	}
	if asked, ok := f.Metadata[advisoryQueryKey]; ok {
		return asked == q.binary
	}
	return f.Metadata["origin"] == ""
}

// upgradeRemediation names the fix. Source-keyed distributions are queried by
// SOURCE package, so the fixed version is the source's: for a binary built
// from a differently-named source (libssl3 from openssl) the text says so, or
// it pairs the binary's name with another package's version.
func upgradeRemediation(binary, source, fixed string) string {
	if binary == "" || binary == source {
		return fmt.Sprintf("Upgrade %s to %s.", source, fixed)
	}
	return fmt.Sprintf("Upgrade %s to the build from source package %s %s.", binary, source, fixed)
}

// supplyChainFinding shapes one hit into a finding on the binary package purl
// (named name). The hit's check id is one CVE of the advisory — a distro
// advisory bundling several CVEs becomes one finding per CVE, so KEV and EPSS see
// each — or the advisory id when it names none, and ALWAYS for a MAL-*
// (OpenSSF malicious-packages) advisory whatever CVE it aliases.
//
// A malicious-package advisory that also has a CVE alias is not a rare edge
// case — it's the norm for the highest-profile campaigns, which are exactly
// the ones that get a CVE assigned. isMaliciousPackage
// (internal/app/enrich/sources_supply_chain.go) gates purely on a "MAL-"
// CheckID prefix, so preferring the CVE alias here would silently defeat that
// check, reinstating the must-fix/score-floor demotion it exists to prevent
// on precisely the incidents that matter most.
//
// The id is DeterministicID(checkID, purl) — unchanged from the per-advisory
// scheme for an advisory's first CVE — and the advisory ids stay as references.
func supplyChainFinding(p osv.Package, purl, name string, h osv.Hit, now time.Time) finding.Finding {
	v := h.Vuln
	malicious := osv.IsMalicious(v.ID)
	title, description := h.Describe(p.Name)
	meta := h.Metadata()
	meta[advisoryQueryKey] = p.Name
	remediation := finding.NoFixedVersionRemediation
	if fixed := h.FixedVersion(p); !malicious && fixed != "" {
		meta["fixed_package"] = p.Name
		meta["fixed_version"] = fixed
		remediation = upgradeRemediation(name, p.Name, fixed)
	}
	// A malicious package is not remediated by upgrading. The advisory says the
	// published artefact contains hostile code, so anything that installed it
	// must be treated as compromised — "no fixed version published yet" reads as
	// "wait for one", which is the opposite of what this needs.
	if malicious {
		remediation = fmt.Sprintf(
			"Remove %s at the affected version and block its use in builds. Identify hosts and CI jobs that installed it. "+
				"On affected systems, investigate execution, rotate exposed credentials and audit outbound traffic.",
			name)
		if cve := v.CVE(p); cve != "" {
			// Preserved even though it lost the CheckID slot above, so KEV
			// (internal/intel/kev) and EPSS (internal/app/enrich/sources_epss.go)
			// can still match this finding by its CVE alias via their
			// Metadata["cve"] fallback — a confirmed-malicious package is not
			// exempt from also being a tracked, possibly actively-exploited CVE.
			meta["cve"] = cve
		}
	}
	return finding.Finding{
		ID:           dbutil.DeterministicID(h.CheckID, purl),
		Source:       "supply_chain",
		Type:         "vulnerable_dependency",
		Severity:     h.Severity,
		Title:        title,
		Description:  description,
		ResourceType: "package",
		ResourceID:   purl,
		ResourceName: name,
		Region:       "global",
		CheckID:      h.CheckID,
		Remediation:  remediation,
		DetectedAt:   now,
		Metadata:     meta,
	}
}
