package enrich

import (
	"context"
	"errors"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/memory"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Source names — stable identifiers used in the score breakdown.
const (
	sourceBaseSeverity = "base_severity"
	sourceKEV          = "kev"
	sourceBlastRadius  = "blast_radius"
	sourceTeamHistory  = "team_history"
	sourceAttackPaths  = "attack_paths"
	sourceToxicCombo   = "toxic_combo"
	sourceCrossCluster = "cross_cluster"
	sourceExposureType = "exposure_type"

	sourceInternetReach   = "internet_reach"
	sourceIdentityHygiene = "identity_hygiene"
	sourceFindingAge      = "finding_age"
	sourceDNSTakeover     = "dns_takeover"
	sourceTakeoverProbe   = "takeover_probe"
)

// blastDepth lets the walk size a finding's reach at its seed's own depth
// (graphschema.BlastDepthFor), the one every other blast-radius reader uses.
const blastDepth = graphschema.BlastDepthBySeed

// ── base severity ───────────────────────────────────────────────────────────

// BaseSeverity maps the scanner's raw severity to a base contribution. This is
// what keeps raw severity an INPUT rather than the surfaced value.
type BaseSeverity struct{}

func (BaseSeverity) Name() string { return sourceBaseSeverity }

func (BaseSeverity) Evaluate(_ context.Context, f finding.Finding) (Factor, bool, error) {
	pts := 2 // unknown/info
	sev, detail, limited := platformLimitedSeverity(f)
	if !limited {
		detail = string(f.Severity)
	}
	switch sev {
	case finding.SeverityCritical:
		pts = 40
	case finding.SeverityHigh:
		pts = 30
	case finding.SeverityMedium:
		pts = 18
	case finding.SeverityLow:
		pts = 8
	}
	return Factor{Source: sourceBaseSeverity, Points: pts, Detail: detail}, true, nil
}

// ── KEV / threat intel ──────────────────────────────────────────────────────

// KEV contributes when a finding is flagged known-exploited (set on the finding
// by the KEV refresh job — no second catalog lifecycle here). A KEV hit
// floors the score so it always pages, with two exceptions that floor to the
// high band instead. A package that PROVABLY runs nowhere (asset.DeployAbsent —
// every container runtime Vulngraph collects has a workload inventory and none
// runs it): known exploited, but nothing to exploit yet: fix it, do not wake
// anyone. Deployed and unknown deploy state both keep the page floor — a package
// nothing was reading the runtime of must not be read as undeployed. And a CVE
// the distribution rates unimportant or negligible for the package
// (kevDistroDownrated), which is also capped below page.
type KEV struct {
	// Deploy decides a supply-chain package's deploy state. Optional: nil keeps
	// the page floor for every KEV finding.
	Deploy DeployStateProvider
}

// DeployStateProvider reports a package's tri-state deploy state.
// SupplyChainExposure satisfies it.
type DeployStateProvider interface {
	PackageDeployState(ctx context.Context, packageID string) (asset.DeployState, asset.WorkloadInventory, error)
}

func (KEV) Name() string { return sourceKEV }

func (k KEV) Evaluate(ctx context.Context, f finding.Finding) (Factor, bool, error) {
	if !f.KnownExploited {
		return Factor{}, false, nil
	}
	factor := Factor{
		Source: sourceKEV,
		Points: 30,
		Floor:  ThresholdPage,
		Detail: "known exploited (CISA KEV)",
	}
	if reason, ok := kevDistroDownrated(f); ok {
		// The distribution's own tracker says the package does not ship the
		// vulnerable code in a form that matters: held in the high band, below
		// page, whatever else it scores. Still open, still elevated.
		factor.Floor, factor.Ceiling = ThresholdHigh, ThresholdPage
		factor.Detail = "known exploited (CISA KEV), held below page: " + reason
		return factor, true, nil
	}
	if k.Deploy == nil || (!isSupplyChainPackage(f) && !isSupplyChainImage(f)) || isMaliciousPackage(f) {
		return factor, true, nil
	}
	var state asset.DeployState
	var err error
	if isSupplyChainImage(f) {
		images, ok := k.Deploy.(ImageDeployProvider)
		if !ok {
			return factor, true, nil
		}
		_, _, _, _, state, err = images.ImageDeploy(ctx, f.ResourceID)
	} else {
		state, _, err = k.Deploy.PackageDeployState(ctx, f.ResourceID)
	}
	if err != nil {
		// An unreadable deploy state is unknown, and unknown pages. Returning the
		// factor with the error keeps the floor while the source is reported unmeasured.
		return factor, true, fmt.Errorf("kev deploy state: %w", err)
	}
	if state == asset.DeployAbsent {
		factor.Floor = ThresholdHigh
		kind := "package"
		if isSupplyChainImage(f) {
			kind = "image"
		}
		factor.Detail = "known exploited (CISA KEV), but absent from every inventoried runtime: no workload runs the " + kind + " and every container runtime has a workload inventory"
	}
	return factor, true, nil
}

// ── exposure type boost ─────────────────────────────────────────────────────

// ExposureType adds a base contribution for findings whose check type is
// "exposure" (internet-facing assets: public IP, open firewall, public
// bucket, NodePort service, etc.). Medium-severity exposure findings score
// only 18 from BaseSeverity, which keeps them below the high band even with
// blast radius — too low for assets directly reachable from the internet.
//
// This source adds a bonus that ensures exposure-type findings reach the
// high band (≥61) when they have any blast radius. It adds 12 points for
// medium and 0 for high/critical (which already have sufficient base).
// New intelligence domains are required to be separate Sources; this
// follows that pattern rather than hard-coding into BaseSeverity.
//
// Exposure words the factor by the public-access verdict (publicAccess): the
// points are the same either way, but a check that saw an endpoint the
// exposure rules grade possible is not called observed. Nil words it by the
// check alone.
type ExposureType struct {
	Exposure ExposureTierReader
}

func (ExposureType) Name() string { return sourceExposureType }

func (e ExposureType) Evaluate(ctx context.Context, f finding.Finding) (Factor, bool, error) {
	if !exposureTypeCovers(f) {
		return Factor{}, false, nil
	}
	detail := exposureTypeObservedDetail
	if publicAccess(ctx, e.Exposure, f) == asset.PublicAccessPossibly {
		detail = exposureTypePossibleDetail
	}
	return Factor{
		Source: sourceExposureType,
		Points: 12,
		Detail: detail,
	}, true, nil
}

// ── blast radius ────────────────────────────────────────────────────────────

// BlastRadiusProvider sizes a finding's reach. asset.Service also provides the
// narrower account summary below. Both paths use the same ClickHouse traversal;
// a breakdown is always paired with its own count, never another walk's count.
type BlastRadiusProvider interface {
	BlastRadius(ctx context.Context, seedID string, maxDepth int) (asset.BlastRadius, error)
}

type blastAccountProvider interface {
	BlastRadiusAccounts(context.Context, string, int) (asset.BlastAccountCounts, error)
}

// BlastRadiusCounter is the native graph's bounded reachable count.
// graphstore.Service implements it. Counts distinct reachable Asset+IamRole nodes,
// excluding the seed — versus the ClickHouse provider's len(Assets), which walks all
// edge types and includes the seed.
//
// BlastRadiusCounter deliberately stays a plain count, not a breakdown: the graph engine's
// immutable adjacency supplies a bounded count without reading ClickHouse.
// See countWithBreakdown for how the providers' different load sets are combined.
type BlastRadiusCounter interface {
	BlastRadiusCount(ctx context.Context, seedID string, depth int) (int, error)
}

// BlastRadiusMeasurer is a BlastRadiusCounter that also says when its count
// is a floor (asset.BlastLowerBound: the walk holds an AWS identity part of
// whose grants the graph does not model). lowerBound is "" for a full count.
// The engine counter and BlastRadius implement it; a counter that does not is
// read as a full count.
type BlastRadiusMeasurer interface {
	BlastRadiusMeasure(ctx context.Context, seedID string, depth int) (n int, lowerBound string, err error)
}

// blastCount is one walk's answer: the count, its account breakdown when one
// was read, and its lower-bound reason.
type blastCount struct {
	n          int
	bd         *BlastBreakdown
	lowerBound string
	// unconfirmed: the account breakdown that could discount n failed to
	// read, so n stands undiscounted for this finding only.
	unconfirmed bool
}

// BlastRadius scores how many assets a finding's resource can reach — a wider
// blast radius is riskier.
//
// Counter (graph engine) is the primary when set. Provider (ClickHouse) confirms the
// account distribution for larger counts and is the fallback when the graph engine is
// unavailable or returns an error. Set Counter = graphstore.Service in
// production; leave nil for tests or when the graph engine is disabled.
type BlastRadius struct {
	Provider BlastRadiusProvider // CH BFS fallback (asset.Service)
	Counter  BlastRadiusCounter  // The graph engine primary (graphstore.Service); nil → use Provider
	// Graph, when set with Counter, lets an empty graph engine be told from a
	// missing seed. nil means emptiness is not checked.
	Graph GraphPopulation
	// Sweep vouches for the engine count: the engine's topology is loaded
	// from the same graph_edges the ClickHouse walk reads, so with no current
	// correlation sweep behind the seed its count is unmeasured too
	// (asset.ErrBlastStale). nil means nothing vouches for it: Counter is not
	// asked, and Provider, whose walk checks the sweep itself, answers.
	Sweep BlastSweepGate
	// Fallback, when set, is told each time the engine count is handed to
	// the ClickHouse walk, with why: BlastFallbackSeedUnloaded (the seed is
	// not loaded, or the engine count may be short: a pruned neighbour or a
	// zero to confirm) or BlastFallbackEngineError.
	Fallback func(reason string)
	// Workloads, when set, answers a workload controller's blast radius as
	// its pods' reach, as the asset page and MCP count it; nil walks the
	// controller row itself, which is unmeasured.
	Workloads WorkloadBlaster
}

// WorkloadBlaster is a workload controller's blast radius through its pods
// (assetctx.WorkloadBlast). ok is false for any other asset. assetType is
// the seed's type when known ("" reads it).
type WorkloadBlaster interface {
	WorkloadBlastRadius(ctx context.Context, id, assetType string) (br asset.BlastRadius, ok bool, err error)
}

// BlastSweepGate says whether a current correlation sweep stands behind a
// blast walk from the resource. asset.Service implements it.
type BlastSweepGate interface {
	BlastCorrelated(ctx context.Context, resourceID string) error
}

// Reasons a BlastRadius engine count falls back to ClickHouse (Fallback).
const (
	BlastFallbackSeedUnloaded = "seed_unloaded"
	BlastFallbackEngineError  = "engine_error"
)

// GraphPopulation reports how many nodes the graph engine holds.
// graphstore.Service implements it.
type GraphPopulation interface {
	NodeCount() int64
}

func (BlastRadius) Name() string { return sourceBlastRadius }

// BlastRadiusCount answers the plain-count question through the same
// graph-engine-primary/ClickHouse-fallback traversal countWithBreakdown already runs
// for scoring, discarding the breakdown. This makes BlastRadius itself satisfy
// BlastRadiusCounter, so a caller wires the whole source rather than the bare
// The graph engine Counter (no fallback, unmeasured whenever the graph engine is down) — must-fix
// classification then measures blast radius via the exact same traversal
// scoring uses, and the two can never disagree about HOW
// it was measured, only (if at all) the resulting count.
func (b BlastRadius) BlastRadiusCount(ctx context.Context, seedID string, depth int) (int, error) {
	n, _, err := b.countWithBreakdown(ctx, seedID)
	return n, err
}

// BlastRadiusMeasure is BlastRadiusCount with the count's lower-bound reason,
// from the same memoized walk (BlastRadiusMeasurer).
func (b BlastRadius) BlastRadiusMeasure(ctx context.Context, seedID string, depth int) (int, string, error) {
	c, err := b.measure(ctx, seedID)
	return c.n, c.lowerBound, err
}

func (b BlastRadius) Evaluate(ctx context.Context, f finding.Finding) (Factor, bool, error) {
	if f.ResourceID == "" {
		return Factor{}, false, nil
	}
	if why := finding.RepoBlastNotItsOwn(f); why != "" {
		// A leaked secret or a finding declared in code (an IaC manifest, a
		// code-scanning hit) sits on the github_repo, whose only edges are its
		// CI graph: its workflows, App token scopes and OIDC roles. That graph
		// is not what a leaked key unlocks, nor the blast radius of a
		// DaemonSet manifest or a vulnerable dependency, so the family is
		// scored by severity and its signal floor (SignalFloor), as that
		// factor says. A finding in the CI itself (a workflow's code
		// injection or untrusted checkout) does reach that graph, and is
		// scored on it.
		return Factor{Source: sourceBlastRadius, Detail: "not scored: " + why}, true, nil
	}
	c, err := b.measure(ctx, f.ResourceID)
	if errors.Is(err, asset.ErrBlastStale) {
		// Not structural: it clears when a sweep covers the resource, so the
		// source is unmeasured and the finding is enriched again.
		return Factor{}, false, fmt.Errorf("blast radius: %w: %w", ErrSourceNotReady, err)
	}
	if reason := asset.BlastUnwalkableReason(err); reason != "" {
		// Structural, not a failed read: retrying cannot measure it, so it is
		// not reported as an unmeasured source (which re-enriches every 30
		// minutes). The factor adds nothing and says why, never "0 reachable".
		return Factor{Source: sourceBlastRadius, Detail: "unmeasured: " + reason}, true, nil
	}
	if err != nil {
		return Factor{}, false, fmt.Errorf("blast radius: %w", err)
	}
	if c.lowerBound != "" && c.n == 0 {
		// A floor of zero is no answer: "at least 0" read as a measured
		// zero beside a blast radius the page calls unknown.
		return Factor{Source: sourceBlastRadius, Detail: blastZeroFloorDetail(c.lowerBound)}, true, nil
	}
	if c.lowerBound != "" {
		// A floor scores on what it reached and never on an account
		// discount: the grants it misses may sit in any account, as a
		// truncated walk's may. The detail says it is a floor.
		pts, _ := blastPoints(c.n, nil)
		return Factor{Source: sourceBlastRadius, Points: pts, Detail: asset.BlastAtLeast(c.n, c.lowerBound) + " reachable assets"}, true, nil
	}
	pts, detail := blastPoints(c.n, c.bd)
	return Factor{
		Source: sourceBlastRadius,
		Points: pts,
		Detail: detail,
	}, true, nil
}

// blastAccountCap is the maximum number of reachable assets in a SINGLE
// account/project that count as independent blast targets. Assets in that
// same account beyond the cap are evidence of a shared identity mesh (e.g.
// GCP service-account impersonation, which fans out project-wide, not per
// finding) rather than additional independent exposure.
//
// This constant doubles as the ONLY count-based branch left in the blast
// scoring path (see confirmBreakdown): a breakdown can never change the score
// of a count at or below the cap, because every account's contribution is
// already <= the cap, so summing min(contribution, cap) per account is a
// no-op. That is an exact algebraic bound, not a guess about where tiers
// happen to land — a threshold based on tier-boundary guessing was tried
// and produced a non-monotonic score (a lower count scoring higher than a
// count just above it), which this replaces.
const blastAccountCap = 3

// BlastBreakdown is the per-account shape behind a reachable-asset count.
// It is always built from, and only ever paired with, the SAME walk's own
// total (see countWithBreakdown) — never stitched onto a count from a
// different engine's traversal, so Total below is always exactly the score's
// `n`. blastPoints trusts that invariant instead of re-deriving or scaling.
type BlastBreakdown struct {
	// Total is the number of reachable assets (excluding the seed) the
	// breakdown was built from — the same walk's own count, always.
	Total int
	// ByAccount counts reachable assets per AccountID. An asset with an empty
	// AccountID gets its own singleton entry (keyed by its index) rather than
	// being merged with other accountless assets: assets with no account in
	// common share no blast surface, so treating them as one cluster would
	// discount unrelated exposure instead of a real identity mesh.
	ByAccount map[string]int
	// lowerBound is the same walk's asset.BlastLowerBound reason.
	lowerBound string
}

// breakdownFromAssets groups a ClickHouse BlastRadius walk's reachable assets
// by AccountID, excluding the seed asset itself (asset.BlastRadius.Assets
// includes it, but the seed is not part of its own reach).
func breakdownFromAssets(seedID string, assets []asset.Asset) BlastBreakdown {
	bd := BlastBreakdown{ByAccount: make(map[string]int, len(assets))}
	n := 0
	for i, a := range assets {
		if a.ID == seedID {
			continue
		}
		key := a.AccountID
		if key == "" {
			key = fmt.Sprintf("__singleton_%d", i)
		}
		bd.ByAccount[key]++
		n++
	}
	bd.Total = n
	return bd
}

// countWithBreakdown returns the reachable-asset count and, when available,
// its per-account breakdown. the graph engine's immutable adjacency drives the count
// when set; ClickHouse's BFS is the
// fallback when the graph engine is unavailable or errors.
//
// The breakdown itself always comes from ClickHouse — the graph engine's
// BlastRadiusCounter deliberately stays a plain count with no per-account
// dimension (see its doc) — but WHENEVER a ClickHouse breakdown is fetched at
// all, its own total REPLACES n as the score's count (see confirmBreakdown):
// a breakdown is never stitched onto a count from a different walk, which
// would let a same-VPC cluster that exists only in ClickHouse's edge set
// wrongly demote a graph-engine-measured, genuinely broad finding. The two paths
// below therefore reach the identical (n, bd) pair for identical underlying
// data regardless of which one ran.
//
// When no breakdown is available at all (Provider unset, the graph engine
// count within blastAccountCap, or the confirmatory call errors), bd is nil
// and blastPoints scores on the raw count unchanged — absence of breakdown
// evidence must never manufacture a discount.
func (b BlastRadius) countWithBreakdown(ctx context.Context, resourceID string) (int, *BlastBreakdown, error) {
	c, err := b.measure(ctx, resourceID)
	return c.n, c.bd, err
}

// measure is countWithBreakdown with the walk's lower-bound reason.
func (b BlastRadius) measure(ctx context.Context, resourceID string) (blastCount, error) {
	return blastMemoFrom(ctx).count(ctx, resourceID, b.pageWalk)
}

// pageWalk is walkCount shared by the findings of one enrich page (pageMemo):
// a measured count, or the structural answer that the seed cannot be walked,
// is the same for every finding on the resource. Anything else (a stale
// sweep, an unbuilt graph, a failed read) is walked again by the next one.
func (b BlastRadius) pageWalk(ctx context.Context, resourceID string) (blastCount, error) {
	op := fmt.Sprintf("blast/%t/%t/%t", b.Counter != nil, b.Sweep != nil, b.Graph != nil)
	c, err := pageRead(ctx, b.Provider, op, resourceID, isBlastUnwalkable, func() (blastCount, error) {
		c, err := b.walkCount(ctx, resourceID)
		if err == nil && c.unconfirmed {
			return c, errBreakdownUnconfirmed // not kept: the next finding confirms again
		}
		return c, err
	})
	if errors.Is(err, errBreakdownUnconfirmed) {
		return c, nil
	}
	return c, err
}

var errBreakdownUnconfirmed = errors.New("blast radius: account breakdown unread")

func isBlastUnwalkable(err error) bool { return asset.BlastUnwalkableReason(err) != "" }

// knownUnwalkable is the unwalkable answer for a seed whose current row the
// enrichment holds (asset.WithCurrentRow) and whose type no walk can leave. It
// is the answer both walks give such a seed (the engine when it holds the
// seed, ClickHouse from the seed's type), so a seed the engine never loaded,
// a package above all, is answered without asking either.
func knownUnwalkable(ctx context.Context, resourceID string) error {
	at, ok := asset.KnownAccountType(ctx, resourceID)
	if !ok {
		return nil
	}
	if err := asset.BlastUnwalkable(at.Type, resourceID); err != nil {
		return fmt.Errorf("blast radius: %w", err)
	}
	return nil
}

// walkCount is countWithBreakdown without the per-finding memo.
func (b BlastRadius) walkCount(ctx context.Context, resourceID string) (blastCount, error) {
	if b.Workloads != nil {
		at, _ := asset.KnownAccountType(ctx, resourceID)
		br, ok, err := b.Workloads.WorkloadBlastRadius(ctx, resourceID, at.Type)
		if errors.Is(err, asset.ErrWorkloadNoPods) {
			// Retryable, never structural: the workload is scored again once
			// its pods are in the inventory.
			return blastCount{}, fmt.Errorf("blast radius: %w: the workload has no pod in the inventory", ErrSourceNotReady)
		}
		if err != nil {
			return blastCount{}, fmt.Errorf("blast radius: workload: %w", err)
		}
		if ok {
			// The pods' reach, the pods not counted, under the same account
			// cap the ClickHouse walk's breakdown applies; a walk cut at its
			// budget is a floor as much as an identity gap is.
			bd := breakdownFromAssets(br.SeedID, br.Reachable())
			bd.lowerBound = graphschema.BlastFloorReason(br.Truncated, br.LowerBound)
			return blastCount{n: bd.Total, bd: &bd, lowerBound: bd.lowerBound}, nil
		}
	}
	askEngine := b.Counter != nil && b.Sweep != nil
	if askEngine {
		switch err := b.Sweep.BlastCorrelated(ctx, resourceID); {
		case errors.Is(err, asset.ErrNotFound):
			// No asset row: ClickHouse answers it, as it did before the
			// sweep check, and nothing will ever correlate it.
			askEngine = false
		case err != nil:
			return blastCount{}, err
		}
	}
	if askEngine {
		// An empty graph misses every seed, and the ClickHouse fallback would then
		// walk the edges for each finding. The reach is unknown until the graph
		// is built, so say so; the finding is re-enriched once it is.
		if b.Graph != nil && b.Graph.NodeCount() == 0 {
			return blastCount{}, fmt.Errorf("graph engine holds no nodes yet: %w", ErrSourceNotReady)
		}
		n, lowerBound, err := b.engineCount(ctx, resourceID)
		if errors.Is(err, asset.ErrBlastUnwalkable) {
			return blastCount{}, err // ClickHouse walks the same types, so it cannot answer either
		}
		if err == nil {
			bd, failed := b.confirmBreakdown(ctx, resourceID, n)
			if bd != nil {
				// The breakdown is the ClickHouse walk's own: its lower bound
				// stands beside the engine's.
				return blastCount{n: bd.Total, bd: bd, lowerBound: firstNonEmpty(lowerBound, bd.lowerBound)}, nil
			}
			return blastCount{n: n, lowerBound: lowerBound, unconfirmed: failed}, nil
		}
		if errors.Is(err, ErrBlastSeedUnloaded) {
			// A seed the engine never loaded whose type no walk leaves:
			// ClickHouse would refuse it on that type, so it is not asked.
			if err := knownUnwalkable(ctx, resourceID); err != nil {
				return blastCount{}, err
			}
		}
		// A seed outside the loaded topology is the normal state between a sync
		// and the next graph rebuild; ClickHouse answers it below.
		lvl, reason := log.FromContext(ctx).Warn(), BlastFallbackEngineError
		if errors.Is(err, ErrBlastSeedUnloaded) {
			lvl, reason = log.FromContext(ctx).Debug(), BlastFallbackSeedUnloaded
		}
		if b.Fallback != nil {
			b.Fallback(reason)
		}
		lvl.Err(err).Str("resource_id", resourceID).
			Msg("blast_radius: graph engine count failed, falling back to ClickHouse")
	}
	if b.Provider == nil {
		return blastCount{}, nil
	}
	if err := knownUnwalkable(ctx, resourceID); err != nil {
		return blastCount{}, err
	}
	bd, truncated, err := b.accountBreakdown(ctx, resourceID)
	if err != nil {
		return blastCount{}, err
	}
	if truncated {
		// The visited assets are a lower bound, not an account distribution
		// for the whole walk. A partial sample must never establish a discount.
		return blastCount{n: bd.Total, lowerBound: graphschema.BlastFloorReason(true, bd.lowerBound)}, nil
	}
	return blastCount{n: bd.Total, bd: &bd, lowerBound: bd.lowerBound}, nil
}

// engineCount asks the engine counter, with its lower bound when it can say.
func (b BlastRadius) engineCount(ctx context.Context, resourceID string) (int, string, error) {
	if m, ok := b.Counter.(BlastRadiusMeasurer); ok {
		return m.BlastRadiusMeasure(ctx, resourceID, blastDepth)
	}
	n, err := b.Counter.BlastRadiusCount(ctx, resourceID, blastDepth)
	return n, "", err
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// confirmBreakdown fetches the ClickHouse account breakdown for a graph-engine-driven
// count. It skips the round trip only when n is already at or below
// blastAccountCap — an exact bound (see blastAccountCap doc), not a magic
// count threshold: no breakdown shape can discount a count that low, so
// skipping there can never diverge from the un-skipped answer. Errors are
// swallowed to a nil breakdown: the graph engine count already stands as the score,
// and a failed confirmation must not block or degrade it (see
// countWithBreakdown doc). A truncated walk is also insufficient evidence for
// discounting: its account sample may omit independent targets.
//
// failed reports the swallowed error, so the answer is not shared with the
// page's other findings (pageWalk): each of them confirms again.
func (b BlastRadius) confirmBreakdown(ctx context.Context, resourceID string, n int) (bd *BlastBreakdown, failed bool) {
	if n <= blastAccountCap || b.Provider == nil {
		return nil, false
	}
	got, truncated, err := b.accountBreakdown(ctx, resourceID)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("resource_id", resourceID).
			Msg("blast_radius: account breakdown fetch failed, scoring without same-account dedupe")
		return nil, true
	}
	if truncated {
		return nil, false // retain the native count; an incomplete sample cannot discount it
	}
	return &got, false
}

func (b BlastRadius) accountBreakdown(ctx context.Context, resourceID string) (BlastBreakdown, bool, error) {
	if provider, ok := b.Provider.(blastAccountProvider); ok {
		counts, err := provider.BlastRadiusAccounts(ctx, resourceID, blastDepth)
		if err != nil {
			return BlastBreakdown{}, false, fmt.Errorf("blast account counts: %w", err)
		}
		return BlastBreakdown{Total: counts.Total, ByAccount: counts.ByAccount, lowerBound: counts.LowerBound}, counts.Truncated, nil
	}
	br, err := b.Provider.BlastRadius(ctx, resourceID, blastDepth)
	if err != nil {
		return BlastBreakdown{}, false, fmt.Errorf("blast radius: %w", err)
	}
	bd := breakdownFromAssets(resourceID, br.Assets)
	bd.lowerBound = br.LowerBound
	return bd, br.Truncated, nil
}

// blastPoints weights the reachable-asset count into a score contribution and
// the human/LLM-facing explanation of it, from the SAME numbers — one source
// of truth for whether a finding's score was discounted, and why.
//
// At blastDepth = 2 the walk crosses the service-account impersonation mesh,
// which in GCP is project-wide: without the per-account cap below, a finding
// in a project with a large service-account population would report that
// population as its own blast radius — every privesc finding in the project
// landing in the same top tier together, regardless of its own actual reach.
//
// bd, when non-nil, breaks the count down by account (see BlastBreakdown).
// EVERY account's contribution is capped at blastAccountCap independently —
// not just the single dominant one: two distinct smaller meshes are just as
// much shared-identity fan-out as one large one, and capping only the
// dominant cluster would under-discount the rest. There is no "is n above/
// below some magic count" branch here at all — bd is either present (score
// from its capped per-account sum) or absent (score from the raw count); see
// countWithBreakdown for why that is the only distinction that can ever
// arise from a graph-engine-up/graph-engine-down difference.
func blastPoints(n int, bd *BlastBreakdown) (points int, detail string) {
	total := n
	if bd != nil {
		// bd always carries its own walk's total (see countWithBreakdown) —
		// never a count from a different engine's traversal.
		total = bd.Total
	}
	if total <= 0 {
		return 0, reachableAssetsDetail(0)
	}
	effective := total
	cappedAccounts := 0
	if bd != nil {
		capped := 0
		for _, c := range bd.ByAccount {
			if c > blastAccountCap {
				c = blastAccountCap
				cappedAccounts++
			}
			capped += c
		}
		effective = capped
	}
	switch {
	case effective <= 3:
		points = 4
	case effective <= 10:
		points = 10
	case effective <= 50:
		points = 16
	default:
		points = 20
	}
	detail = reachableAssetsDetail(total)
	if cappedAccounts > 0 {
		detail += fmt.Sprintf(" (%d account(s) over %d capped as shared identity mesh, not independent targets — %d counted)",
			cappedAccounts, blastAccountCap, effective)
	}
	return points, detail
}

// reachableAssetsDetail counts the blast walk's reach for the factor detail.
// The decision trace records its own walk at decision time, so this says which
// walk it is.
func reachableAssetsDetail(n int) string {
	noun := "assets"
	if n == 1 {
		noun = "asset"
	}
	return fmt.Sprintf("%d reachable %s at the last scoring", n, noun)
}

// ── team history ────────────────────────────────────────────────────────────

// AssetConfidenceProvider reports how we have historically fared on an asset
// type across all action classes. memory.Service implements it.
type AssetConfidenceProvider interface {
	AssetConfidence(ctx context.Context, assetType string) (memory.Confidence, error)
}

// TeamHistory inverts our track record on an asset type into risk: an asset type
// we handle reliably scores 0, one we handle poorly scores more.
//
// No track record (insufficient evidence) scores 0, not the maximum: Vulngraph
// never executes remediations on its own (ADR 087), so almost no asset type
// accrues outcomes, and scoring "insufficient" high would be a near-constant +10
// on every finding — a measurement of nothing that pushes whole populations
// across band thresholds. Absence of history is not evidence of risk.
type TeamHistory struct{ Provider AssetConfidenceProvider }

func (TeamHistory) Name() string { return sourceTeamHistory }

func (t TeamHistory) Evaluate(ctx context.Context, f finding.Finding) (Factor, bool, error) {
	conf, err := t.Provider.AssetConfidence(ctx, f.ResourceType)
	if err != nil {
		return Factor{}, false, fmt.Errorf("team history: %w", err)
	}
	pts := 0
	switch conf.Band {
	case memory.BandInsufficient:
		pts = 0
	case memory.BandLow:
		pts = 8
	case memory.BandMedium:
		pts = 4
	case memory.BandHigh:
		pts = 0
	}
	return Factor{Source: sourceTeamHistory, Points: pts, Detail: string(conf.Band)}, true, nil
}
