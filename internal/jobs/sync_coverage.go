// Known coverage gaps: regions a sync leaves out on purpose, so a region that
// can never be read does not hold the connector partial forever.
package jobs

import (
	"cmp"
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
// sweep for more than connector.DefaultStaleAfter, and with no asset collected
// from them this sweep. Such a region (an opt-in region an egress rule
// blocks, or one a network change cut off after it was read) will not be read
// until the network changes, so it is a known gap to name, not progress to
// wait for: left partial, it would hold the connector, and every control of
// its cloud, at "cannot pass" forever with no one asked to act. Named as a
// gap it is the admin's to fix (the egress) or to exclude for good
// (excluded_regions). Whatever was read there before stays as last known: no
// scope proves the region complete, so nothing in it is retired, and its open
// findings stay open. One transient dial failure starts a run but excludes
// nothing, and runs that cannot be read exclude nothing.
func unreachableGap(res collect.Result, runs unreachableRuns, now time.Time) []string {
	if !runs.known {
		return nil
	}
	var out []string
	for _, s := range res.UnreachableScopes {
		since, running := runs.since[s]
		if !running || now.Sub(since) <= connector.DefaultStaleAfter || hasAssetIn(res, s) {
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
func observeCoverageGap(ctx context.Context, store unreachableRunStore, connectorID string, res collect.Result, budgetNote, ciemUnread string, now time.Time) coverageGap {
	logger := log.FromContext(ctx)
	since, err := store.UnreachableScopes(ctx, connectorID)
	if err != nil {
		logger.Warn().Err(err).Str("connector_id", connectorID).
			Msg("sync: unreachable runs unreadable — no region is excluded as unreachable this sweep")
	}
	gap := unreachableGap(res, unreachableRuns{since: since, known: err == nil}, now)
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
	for _, s := range res.UnreachableScopes {
		if !slices.Contains(gap, s) {
			return false
		}
	}
	for _, reason := range res.PartialReasons {
		if !slices.Contains(res.UnreachableReasons, reason) {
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

// notOfferedStore keeps the reads a connector's collector found not offered
// (connector.Service).
type notOfferedStore interface {
	SetNotOffered(ctx context.Context, id string, notOffered []connector.NotOffered) error
}

// recordNotOffered stores what a successful sync found not offered: for the
// regions it read, exactly what it found there; for every other region, what
// was found there before, since a region the sync could not reach says
// nothing about what it offers. Unchanged, nothing is written. A failure
// leaves the previous set, which only names an N/A a later sync corrects.
func recordNotOffered(ctx context.Context, store notOfferedStore, c connector.Connector, res collect.Result) {
	var next []connector.NotOffered
	for _, n := range c.NotOffered {
		if !slices.Contains(res.ReadScopes, n.Region) {
			next = append(next, n)
		}
	}
	for _, n := range res.NotOffered {
		next = append(next, connector.NotOffered{Region: n.Scope, What: n.What})
	}
	slices.SortFunc(next, func(a, b connector.NotOffered) int {
		return cmp.Or(cmp.Compare(a.Region, b.Region), cmp.Compare(a.What, b.What))
	})
	next = slices.Compact(next)
	if slices.Equal(next, c.NotOffered) {
		return
	}
	if err := store.SetNotOffered(ctx, c.ID, next); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("connector_id", c.ID).
			Msg("sync: recording what is not offered failed — the connector keeps naming the previous set")
	}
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
