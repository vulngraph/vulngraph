package asset

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// exposureClockSkew separates the writer's clock, which stamps a row's
// synced_at, from the database clock that stamps a sweep's view version. A row
// written within it of the view is treated as possibly missing from the view.
const exposureClockSkew = 2 * time.Minute

// ephemeralLivenessWindow and ephemeralTypes mirror EphemeralLivenessCond: a
// pod, container or job last seen longer ago than the window before the sweep's
// view is dead, which the correlation view leaves out, so no sweep evaluated it.
// The SQL anchors the window at the newest pod last_seen when the view loads,
// which is no later than the view version, so the check moves the edge of the
// window in by the clock-skew margin to stay conservative.
// TestEphemeralLivenessMatchesCondition keeps the pair in step with the SQL.
const ephemeralLivenessWindow = 72 * time.Hour

var ephemeralTypes = []string{"k8s_pod", "container", "k8s_job"}

// ExposureTier is the strongest internet-exposure tier of one asset over its
// fresh exposed_to_internet edges: confirmed, possible, none, or unknown.
//
// none is an answer, not an absence: it needs an asset of a type the exposure
// rules evaluate, no sign in its own metadata that exposure was claimed or
// could not be graded, and a completed full sweep, within the freshness window,
// whose inventory view was taken, with a clock-skew margin, after the asset's
// row was written. Anything less is unknown, including a dead ephemeral asset
// the view excluded.
//
// The row's write time comes from the writer's clock and the view version from
// the database's. A writer clock ahead of the database makes a row look newer
// than it is, which reads unknown: the skew fails safe, and the margin absorbs
// ordinary drift.
func (s *Service) ExposureTier(ctx context.Context, a Asset) (string, error) {
	tier, _, err := s.ExposureAssess(ctx, a)
	return tier, err
}

// ExposureAssess is ExposureTier, saying why an unknown tier is unknown
// (ExposureUnknown; "" when the tier is an answer). A failed read is
// ExposureUnknownReadFailed with its error, except the sweep marker's, which
// is ExposureUnknownNoSweep: an unreadable marker vouches for nothing, as a
// stale one does.
func (s *Service) ExposureAssess(ctx context.Context, a Asset) (string, ExposureUnknown, error) {
	edges, err := s.repo.EdgesOut(ctx, a.ID, "exposed_to_internet")
	if err != nil {
		return ExposureTierUnknown, ExposureUnknownReadFailed, fmt.Errorf("ExposureTier: %w", err)
	}
	sweep := func() (Sweep, error) { return s.repo.LatestSweep(ctx, ExposureReachabilityRule) }
	written := func() (time.Time, error) { return s.repo.AssetWrittenAt(ctx, a.ID) }
	tier, why, err := s.exposureVerdict(a, edges, sweep, written)
	if err != nil {
		return tier, why, fmt.Errorf("ExposureTier: %w", err)
	}
	return tier, why, nil
}

// exposureVerdict is the exposure rule over what ExposureAssess reads. The
// sweep marker and the row's write time are read only when the rule gets to
// them, so a read that is not needed is never made.
func (s *Service) exposureVerdict(a Asset, edges []Edge, readSweep func() (Sweep, error), readWritten func() (time.Time, error)) (string, ExposureUnknown, error) {
	if tier := ExposureEdgesTier(edges); tier != PublicAccessNone {
		return tier, "", nil
	}
	if !graphschema.IsExposureEvaluated(a.Type) {
		return ExposureTierUnknown, ExposureUnknownNotEvaluated, nil
	}
	if ExposureClaimed(a) {
		return ExposureTierUnknown, ExposureUnknownClaimed, nil
	}
	sweep, err := readSweep()
	if err != nil {
		return ExposureTierUnknown, ExposureUnknownNoSweep, err
	}
	if !SweepFresh(sweep, s.now()) {
		return ExposureTierUnknown, ExposureUnknownNoSweep, nil
	}
	// The collector's LastSeen is stamped when collection starts and the row can
	// be inserted minutes later, so it says nothing about whether the sweep's
	// view contained the row. The row's write time does.
	if slices.Contains(ephemeralTypes, a.Type) && a.LastSeen.Before(sweep.ViewVersion.Add(-ephemeralLivenessWindow+exposureClockSkew)) {
		return ExposureTierUnknown, ExposureUnknownEphemeralGone, nil
	}
	written, err := readWritten()
	if err != nil {
		return ExposureTierUnknown, ExposureUnknownReadFailed, err
	}
	if written.IsZero() || !written.Before(sweep.ViewVersion.Add(-exposureClockSkew)) {
		if FirstSeenAfterView(a, sweep.ViewVersion) {
			return ExposureTierUnknown, ExposureUnknownNewAsset, nil
		}
		return ExposureTierUnknown, ExposureUnknownRewritten, nil
	}
	return PublicAccessNone, "", nil
}

// ExposureAssessment is one asset's exposure tier and, when the tier is
// unknown, why (ExposureAssess).
type ExposureAssessment struct {
	Tier string
	Why  ExposureUnknown
}

// ExposureAssessByIDs is ExposureAssessByID for many ids in a fixed number of
// reads: the rows, their exposure edges, the sweep marker and the rows' write
// times, each read once for all of them. Every id is in the answer; one no
// asset row names is ExposureUnknownNotInInventory. Any failed read fails the
// whole call, so no id reads as an answer on partial evidence.
func (s *Service) ExposureAssessByIDs(ctx context.Context, ids []string) (map[string]ExposureAssessment, error) {
	out := make(map[string]ExposureAssessment, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.repo.ByIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("ExposureAssessByIDs: %w", err)
	}
	edges, err := s.repo.ExposureEdgesBatch(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("ExposureAssessByIDs: %w", err)
	}
	sweep, sweepErr := s.repo.LatestSweep(ctx, ExposureReachabilityRule)
	if sweepErr != nil {
		return nil, fmt.Errorf("ExposureAssessByIDs: %w", sweepErr)
	}
	written, err := s.repo.AssetsWrittenAt(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("ExposureAssessByIDs: %w", err)
	}
	bySrc := map[string][]Edge{}
	for _, e := range edges {
		bySrc[e.SrcID] = append(bySrc[e.SrcID], e)
	}
	found := make(map[string]Asset, len(rows))
	for _, a := range rows {
		found[a.ID] = a
	}
	for _, id := range ids {
		a, ok := found[id]
		if !ok {
			out[id] = ExposureAssessment{Tier: ExposureTierUnknown, Why: ExposureUnknownNotInInventory}
			continue
		}
		tier, why, _ := s.exposureVerdict(a, bySrc[id],
			func() (Sweep, error) { return sweep, nil },
			func() (time.Time, error) { return written[id], nil })
		out[id] = ExposureAssessment{Tier: tier, Why: why}
	}
	return out, nil
}

// ExposureAssessByID is ExposureAssess for the asset id names. An id no asset
// row names is unknown (ExposureUnknownNotInInventory), never none.
func (s *Service) ExposureAssessByID(ctx context.Context, id string) (string, ExposureUnknown, error) {
	a, err := s.repo.GetAsset(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return ExposureTierUnknown, ExposureUnknownNotInInventory, nil
	}
	if err != nil {
		return ExposureTierUnknown, ExposureUnknownReadFailed, fmt.Errorf("ExposureAssessByID: %w", err)
	}
	return s.ExposureAssess(ctx, a)
}

// ExposureEdgesTier is the strongest tier over exposed_to_internet edges:
// confirmed, possible, or none when none of them draws either.
func ExposureEdgesTier(edges []Edge) string {
	tier := PublicAccessNone
	for _, e := range edges {
		switch ExposureEdgeTier(e.Properties) {
		case PublicAccessConfirmed:
			return PublicAccessConfirmed
		case PublicAccessPossible:
			tier = PublicAccessPossible
		}
	}
	return tier
}

// ExposureClaims returns, for each of ids whose fresh exposed_to_internet
// edges claim exposure, that claim (confirmed or possible): ExposureEdgesTier,
// the rule the single-asset read applies, keeping only what is not none. An id with no claim is absent: telling none from
// unknown needs the sweep and the row's write time, which the single-asset
// read checks and a list page does not.
func (s *Service) ExposureClaims(ctx context.Context, ids []string) (map[string]string, error) {
	edges, err := s.repo.EdgesOutBatch(ctx, ids, "exposed_to_internet")
	if err != nil {
		return nil, fmt.Errorf("ExposureClaims: %w", err)
	}
	bySrc := map[string][]Edge{}
	for _, e := range edges {
		bySrc[e.SrcID] = append(bySrc[e.SrcID], e)
	}
	out := make(map[string]string, len(bySrc))
	for id, es := range bySrc {
		if tier := ExposureEdgesTier(es); tier != PublicAccessNone {
			out[id] = tier
		}
	}
	return out, nil
}

// ExposureClaimsFresh is ExposureClaims and whether the exposure sweep behind
// them is fresh (SweepFresh over the latest ExposureReachabilityRule sweep),
// the check the single-asset read applies before it calls a missing claim
// none. Without a fresh sweep an id with no claim is unknown, not private;
// the caller must not read it as "not public". An unreadable sweep marker is
// not fresh. Per-row write times are not read: a row rewritten after the
// sweep's view reads as covered here, so a caller that must tell that apart
// uses ExposureAssess.
func (s *Service) ExposureClaimsFresh(ctx context.Context, ids []string) (map[string]string, bool, error) {
	claims, err := s.ExposureClaims(ctx, ids)
	if err != nil {
		return nil, false, fmt.Errorf("ExposureClaimsFresh: %w", err)
	}
	sweep, err := s.repo.LatestSweep(ctx, ExposureReachabilityRule)
	if err != nil {
		return claims, false, nil
	}
	return claims, SweepFresh(sweep, s.now()), nil
}

// AllEdges returns the full edge set plus truncation accounting, used by the
// graph engine bulk sync to decide whether internet_hops may assert ReachNone.
//
// It also says whether an exposure sweep stands behind the exposed_to_internet
// seeds (ExposureUnswept). An unreadable sweep marker is unswept: the reach walk
// then answers unknown, never "not reachable".
func (s *Service) AllEdges(ctx context.Context, proj SyncProjection) (EdgeSyncResult, error) {
	out, err := s.repo.AllEdgesForSync(ctx, proj)
	if err != nil {
		return EdgeSyncResult{}, fmt.Errorf("AllEdges: %w", err)
	}
	sweep, err := s.repo.LatestSweep(ctx, ExposureReachabilityRule)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset: exposure sweep marker unreadable — graph reach reads unknown this rebuild")
	}
	out.ExposureUnswept = err != nil || !SweepFresh(sweep, s.now())
	if !out.ExposureUnswept {
		out.ExposureView = sweep.ViewVersion
		out.ExposureSweptAt = sweep.CompletedAt
	}
	return out, nil
}

// SweepFresh reports whether a full exposure sweep completed within the edge
// freshness window. Without one, a missing exposed_to_internet edge is not an
// answer: the sweep's own edges have aged out of every fresh read. The graph's
// reach walk (EdgeSyncResult.ExposureUnswept) and ExposureTier decide it here,
// so the two cannot disagree about it.
func SweepFresh(sweep Sweep, now time.Time) bool {
	return !sweep.CompletedAt.IsZero() && now.Sub(sweep.CompletedAt) <= graphschema.EdgeFreshnessWindow
}

// FirstSeenInsertMargin bounds how long after an asset's first-seen time its
// row can first reach the inventory. A collector stamps first-seen when
// collection starts, and the sync writes within its job timeout
// (jobs.syncJobTimeout, 30 minutes; TestFirstSeenMarginCoversSyncTimeout pins
// the pair), plus the clock skew between the writer and the database.
const FirstSeenInsertMargin = 30*time.Minute + exposureClockSkew

// SweepCovers returns nil when a full correlation sweep stands behind graph
// reads about a: one completed within the edge freshness window (SweepFresh)
// whose inventory view was taken after a's row could first have been written.
// Otherwise it returns a *BlastStaleError: once the sweep's edges have aged
// out a walk "touches nothing", and an asset the view did not hold has no
// edges yet, so either way an empty walk is unmeasured, never zero. A zero
// first-seen time is unknown, so it is not covered.
//
// ClickHouse is the source of truth for the correlation marker, so the same
// predicate gates the ClickHouse walk, the graph engine's counts and the
// engine's per-node reach (EdgeSyncResult.ExposureView).
func SweepCovers(a Asset, sweep Sweep, now time.Time) error {
	if !SweepFresh(sweep, now) {
		return &BlastStaleError{Why: StaleNoSweep}
	}
	if FirstSeenAfterView(a, sweep.ViewVersion) {
		return &BlastStaleError{Why: StaleNewAsset}
	}
	return nil
}

// FirstSeenAfterView reports whether a sweep whose inventory view was taken at
// view may not have held a: its row could first have been written at or after
// the view (FirstSeenInsertMargin), or its first-seen time is unknown. A zero
// view holds nothing.
func FirstSeenAfterView(a Asset, view time.Time) bool {
	first := FirstSeen(a)
	return first.IsZero() || view.IsZero() || !first.Before(view.Add(-FirstSeenInsertMargin))
}

// FirstSeen is the earliest observation of a on record: FirstDiscoveredAt,
// or DiscoveredAt where that is earlier or the pin is missing. ClickHouse
// reads an unset DateTime as the epoch, which is no observation either. Zero
// means unknown.
func FirstSeen(a Asset) time.Time {
	var first time.Time
	for _, t := range []time.Time{a.FirstDiscoveredAt, a.DiscoveredAt} {
		if t.Unix() > 0 && (first.IsZero() || t.Before(first)) {
			first = t
		}
	}
	return first
}

// ExposureClaimed is true when the asset's own metadata says it is, may be, or
// could not be graded as exposed, so a missing edge cannot be read as clean.
// ExposureTier answers unknown for such an asset, and the graph's reach walk
// does not call it unreachable (graphstore reachOverlay).
func ExposureClaimed(a Asset) bool {
	switch a.Metadata[EdgePropPublicAccess] {
	case ExposureTierUnknown, PublicAccessPossible, PublicAccessConfirmed:
		return true
	}
	return a.Metadata["public"] == "true"
}

// RecordSweep marks that the full sweep of rule, whose inventory view was taken
// at viewVersion, completed.
func (s *Service) RecordSweep(ctx context.Context, rule string, viewVersion time.Time) error {
	if err := s.repo.RecordSweep(ctx, rule, viewVersion); err != nil {
		return fmt.Errorf("RecordSweep: %w", err)
	}
	return nil
}
