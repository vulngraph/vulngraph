// Known coverage gaps: regions a sync leaves out on purpose, so a region that
// can never be read does not hold the connector partial forever.
package jobs

import (
	"context"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// unreachableRuns is since when each scope has been unreachable on every
// sweep (connector_unreachable_scopes), and whether that could be read.
type unreachableRuns struct {
	since map[string]time.Time
	known bool
}

// unreachableGap is the regions this sweep excludes as unreachable: left
// unread because their endpoints could not be reached, unreachable on every
// sweep for more than connector.DefaultStaleAfter, never read in full, and
// with no asset collected from them this sweep. Such a region (an opt-in
// region an egress rule blocks) has no inventory and will not until the
// network changes, so it is a known gap to name, not progress to wait for.
// One transient dial failure starts a run but excludes nothing. Unknown read
// times or runs exclude nothing: "never read" cannot be told from "unreadable".
func unreachableGap(res collect.Result, reads scopeReadTimes, runs unreachableRuns, now time.Time) []string {
	if !reads.known || !runs.known {
		return nil
	}
	var out []string
	for _, s := range res.UnreachableScopes {
		since, running := runs.since[s]
		if !running || now.Sub(since) <= connector.DefaultStaleAfter {
			continue
		}
		if _, read := reads.at[s]; read || hasAssetIn(res, s) {
			continue
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// reachedScopes are the scopes a sweep did not find unreachable: those it
// read, and those it left unread for any other reason (the deadline, not
// started). Either ends an unreachable run, so a run spans only sweeps that
// each found the scope unreachable; ending one early only delays exclusion.
func reachedScopes(res collect.Result) []string {
	out := slices.Clone(res.ReadScopes)
	for _, s := range res.UnreadScopes {
		if !slices.Contains(res.UnreachableScopes, s) {
			out = append(out, s)
		}
	}
	return out
}

// coverageGap is a sweep's regions excluded as unreachable, and whether they
// are its only shortfall (gapOnly).
type coverageGap struct {
	regions []string
	only    bool
}

// unreachableRunStore keeps each scope's unreachable run (connector.Service).
type unreachableRunStore interface {
	UnreachableScopes(ctx context.Context, connectorID string) (map[string]time.Time, error)
	RecordUnreachableScopes(ctx context.Context, connectorID string, unreachable, reached []string, at time.Time) error
}

// observeCoverageGap reads the unreachable runs the sweep extends, decides its
// gap, and records the sweep's reach. A run that cannot be read excludes
// nothing; a run that cannot be written is logged and the next sweep tries
// again, which can only delay an exclusion.
func observeCoverageGap(ctx context.Context, store unreachableRunStore, connectorID string, res collect.Result, reads scopeReadTimes, budgetNote, ciemUnread string, now time.Time) coverageGap {
	logger := log.FromContext(ctx)
	since, err := store.UnreachableScopes(ctx, connectorID)
	if err != nil {
		logger.Warn().Err(err).Str("connector_id", connectorID).
			Msg("sync: unreachable runs unreadable — no region is excluded as unreachable this sweep")
	}
	gap := unreachableGap(res, reads, unreachableRuns{since: since, known: err == nil}, now)
	if err := store.RecordUnreachableScopes(ctx, connectorID, res.UnreachableScopes, reachedScopes(res), now); err != nil {
		logger.Warn().Err(err).Str("connector_id", connectorID).
			Msg("sync: recording the unreachable runs failed — an exclusion may come a sweep later")
	}
	return coverageGap{regions: gap, only: gapOnly(res, gap, budgetNote, ciemUnread)}
}

func hasAssetIn(res collect.Result, region string) bool {
	return slices.ContainsFunc(res.Assets, func(a asset.Asset) bool { return a.Region == region })
}

// gapOnly reports a partial sweep whose only shortfall is the gap: a budget
// or an unreachable region alone made it partial (res.BudgetOnly), the
// collection deadline cut nothing (no budget note), CIEM read everything, and
// every scope left unread is in gap. That sweep read all it can: it reconciles
// deletions and resolutions like a complete one (deletion is still bounded to
// the scopes it proved complete, so nothing in a gap region is retired) and
// records as complete, with the gap stored beside it (recordCoverageGaps) and
// named wherever the connector's coverage is stated.
func gapOnly(res collect.Result, gap []string, budgetNote, ciemUnread string) bool {
	if !res.Partial || !res.BudgetOnly || budgetNote != "" || ciemUnread != "" || len(gap) == 0 {
		return false
	}
	for _, s := range res.UnreadScopes {
		if !slices.Contains(gap, s) {
			return false
		}
	}
	return true
}

// sweepRecord is what a sync records on its connector: the partial-sync note,
// the partial cause and whether the sync counts as partial, plus the regions
// it excludes as unreachable.
type sweepRecord struct {
	note    string
	cause   connector.PartialCause
	partial bool
	gap     []string
	// notClean: never a clean no-op, so the sync backoff does not grow and
	// an excluded region is retried at the normal cadence.
	notClean bool
}

// sweepRecordFor is the record of a sweep: as it was collected, unless its
// only shortfall is regions excluded as unreachable (gap.only). That one
// records as complete with no note, so the partial streak ends and its
// cloud's controls evaluate over what was read; the excluded regions are
// stored and named instead, never dropped from view.
func sweepRecordFor(res collect.Result, gap coverageGap, partial bool, budgetNote, ciemUnread string, reads scopeReadTimes, created, now time.Time) sweepRecord {
	if gap.only {
		return sweepRecord{gap: gap.regions, notClean: true}
	}
	return sweepRecord{
		note:     syncNote(budgetNote, res.PartialReasons, ciemUnread, unreachableSince(res, reads, created, now), stuckNote(res, reads, created, now)),
		cause:    syncPartialCause(res, partial && ciemUnread == "", reads, created, now),
		partial:  partial,
		gap:      gap.regions,
		notClean: partial,
	}
}

// coverageGapStore keeps the regions a connector's last successful sync left
// out (connector.Service).
type coverageGapStore interface {
	SetExcludedRegions(ctx context.Context, id string, excluded, unreachable []string) error
}

// recordCoverageGaps stores the admin's excluded regions and the regions
// excluded as unreachable. A failure leaves the previous gap: the connector
// then names a stale set, which a later sync corrects; it is logged.
func recordCoverageGaps(ctx context.Context, store coverageGapStore, connectorID string, cfg map[string]string, unreachable []string) {
	if err := store.SetExcludedRegions(ctx, connectorID, connector.ExcludedRegionList(cfg), unreachable); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("connector_id", connectorID).
			Msg("sync: recording the excluded regions failed — the connector keeps naming the previous set")
	}
}
