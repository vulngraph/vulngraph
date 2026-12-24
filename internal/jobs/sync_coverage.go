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

// unreachableGap is the regions this sweep excludes as unreachable: left
// unread because their endpoints could not be reached, never read in full,
// on a connector added more than connector.DefaultStaleAfter ago, and with no
// asset collected from them this sweep. Such a region (an opt-in region an
// egress rule blocks) has never had inventory and never will until the
// network changes, so it is a known gap to name, not progress to wait for.
// Unknown read times exclude nothing: "never read" cannot be told from "read
// times unreadable".
func unreachableGap(res collect.Result, reads scopeReadTimes, created, now time.Time) []string {
	if !reads.known || now.Sub(created) <= connector.DefaultStaleAfter {
		return nil
	}
	var out []string
	for _, s := range res.UnreachableScopes {
		if _, read := reads.at[s]; read || hasAssetIn(res, s) {
			continue
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func hasAssetIn(res collect.Result, region string) bool {
	return slices.ContainsFunc(res.Assets, func(a asset.Asset) bool { return a.Region == region })
}

// gapOnly reports a partial sweep whose only shortfall is the gap: a budget
// or an unreachable region alone made it partial (res.BudgetOnly), the
// collection deadline cut nothing (no budget note), CIEM read everything, and
// every scope left unread is in gap. That sweep read all it can and records
// as complete, with the gap stored beside it (recordCoverageGaps) and named
// wherever the connector's coverage is stated.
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
}

// sweepRecordFor is the record of a sweep: as it was collected, unless a
// successful (ok) sweep's only shortfall is regions excluded as unreachable
// (gapOnly). That one records as complete with no note, so the partial streak
// ends and its cloud's controls evaluate over what was read; the excluded
// regions are stored and named instead, never dropped from view.
func sweepRecordFor(res collect.Result, ok, partial bool, budgetNote, ciemUnread string, reads scopeReadTimes, created, now time.Time) sweepRecord {
	gap := unreachableGap(res, reads, created, now)
	if ok && gapOnly(res, gap, budgetNote, ciemUnread) {
		return sweepRecord{gap: gap}
	}
	return sweepRecord{
		note:    syncNote(budgetNote, res.PartialReasons, ciemUnread, unreachableSince(res, reads, created, now), stuckNote(res, reads, created, now)),
		cause:   syncPartialCause(res, partial && ciemUnread == "", reads, created, now),
		partial: partial,
		gap:     gap,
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
