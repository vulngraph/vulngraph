package asset

import (
	"context"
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
	edges, err := s.repo.EdgesOut(ctx, a.ID, "exposed_to_internet")
	if err != nil {
		return ExposureTierUnknown, fmt.Errorf("ExposureTier: %w", err)
	}
	possible := false
	for _, e := range edges {
		switch ExposureEdgeTier(e.Properties) {
		case PublicAccessConfirmed:
			return PublicAccessConfirmed, nil
		case PublicAccessPossible:
			possible = true
		}
	}
	if possible {
		return PublicAccessPossible, nil
	}
	if !graphschema.IsExposureEvaluated(a.Type) || ExposureClaimed(a) {
		return ExposureTierUnknown, nil
	}
	sweep, err := s.repo.LatestSweep(ctx, ExposureReachabilityRule)
	if err != nil {
		return ExposureTierUnknown, fmt.Errorf("ExposureTier: %w", err)
	}
	if !SweepFresh(sweep, s.now()) {
		return ExposureTierUnknown, nil
	}
	// The collector's LastSeen is stamped when collection starts and the row can
	// be inserted minutes later, so it says nothing about whether the sweep's
	// view contained the row. The row's write time does.
	if slices.Contains(ephemeralTypes, a.Type) && a.LastSeen.Before(sweep.ViewVersion.Add(-ephemeralLivenessWindow+exposureClockSkew)) {
		return ExposureTierUnknown, nil
	}
	written, err := s.repo.AssetWrittenAt(ctx, a.ID)
	if err != nil {
		return ExposureTierUnknown, fmt.Errorf("ExposureTier: %w", err)
	}
	if written.IsZero() || !written.Before(sweep.ViewVersion.Add(-exposureClockSkew)) {
		return ExposureTierUnknown, nil
	}
	return PublicAccessNone, nil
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
