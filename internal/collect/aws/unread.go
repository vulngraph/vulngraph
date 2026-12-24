package aws

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type skipFunc = func(err error, region, what string)

// sweepScopes is the order one sweep reads its scopes in: least recently read
// first (cfg's collect.ScopeReadsConfigKey, which sync keeps between sweeps),
// a scope never read before all others, ties in the plain order — the regions
// as listed, then global services (withGlobal). Each sweep reads at least the
// oldest scopes it has time for, so a sweep that always ends at the deadline
// still reads every scope in turn, none left unread for more than about N/k
// sweeps (N scopes, k read per sweep). A scope too big for the whole budget is
// stamped when it leads a sweep (sweepLedger.finish), so it waits its turn
// instead of leading, and starving, every sweep after.
func sweepScopes(cfg map[string]string, regions []string, withGlobal bool) []string {
	out := slices.Clone(regions)
	if withGlobal {
		out = append(out, globalServicesScope)
	}
	reads := collect.DecodeScopeReads(cfg[collect.ScopeReadsConfigKey])
	slices.SortStableFunc(out, func(a, b string) int { return reads[a].Compare(reads[b]) })
	return out
}

// globalServicesShare is the most of the collection budget global services
// may hold, as a divisor of it: half. Their services run concurrently and the
// slowest (IAM, on a large account) sets the scope's time; without a cap one
// slow read ran on to the deadline from wherever in the order it started, and
// every scope behind it went unread (a sweep logged 832 s of global services
// and left me-south-1 unstarted). With it, at least half the budget is left
// for the regions however global services fare.
const globalServicesShare = 2

// errGlobalServicesShare is why global services stopped when they used their
// share. It is deliberately not context.DeadlineExceeded: sweepLedger.finish
// stamps a scope the deadline cut while it led, and a scope cut by its share
// did not have the whole budget. Left unstamped, it is the least recently read
// scope and leads the next sweep, which resumes it with a fresh share.
var errGlobalServicesShare = errors.New("global services used their share of the collection budget")

// runGlobalScope runs global services and returns how long they took and why
// they were cut off, nil when they were not: ctx ended (the sweep's deadline
// or a cancellation, ctx's own error), or their share of the budget from
// sweepStart to ctx's deadline ran out (errGlobalServicesShare). That is read
// from the contexts, not from failures the services report, because many
// collectors swallow an error or return a partial result without one. A
// scope that finished right at either end is then read again first next
// sweep, which costs nothing. A ctx without a deadline has no budget to share.
// The caller does not start the scope once ctx has ended.
func runGlobalScope(ctx context.Context, sweepStart time.Time, fn func(ctx context.Context)) (took time.Duration, cut error) {
	scoped, cancel := ctx, context.CancelFunc(func() {})
	if deadline, ok := ctx.Deadline(); ok {
		share := deadline.Sub(sweepStart) / globalServicesShare
		scoped, cancel = context.WithDeadlineCause(ctx, time.Now().Add(share), errGlobalServicesShare)
	}
	defer cancel()
	started := time.Now()
	fn(scoped)
	took = time.Since(started)
	if err := ctx.Err(); err != nil {
		return took, err
	}
	if scoped.Err() != nil {
		return took, context.Cause(scoped)
	}
	return took, nil
}

// sweepLedger is what one sweep did with its scopes: unread names the ones not
// fully read (the deadline cut them off or never let them start, or their
// endpoints could not be reached), for the connector note and the partial
// flag; unreachable the last kind among them; read the ones sync stamps as
// read, which order the next sweep.
type sweepLedger struct {
	read, unread, unreachable []string
}

// notStarted records scopes the deadline never let start.
func (l *sweepLedger) notStarted(scopes []string) {
	l.unread = append(l.unread, scopes...)
}

// skipped records a region whose endpoints the collector could not connect to
// (probeRegion), in part or whole. It is unread, as every reader of the
// unread scopes must see it (the GuardDuty listing-unread closure among
// them), and also named unreachable, so the budget note leaves it to the
// unreachable note. It is never stamped read, so it keeps its place at the
// front; that costs each sweep its probes (about 25 s at most) and, with only
// EC2 down, the region's other services, whose calls are capped the same way.
// It does not count as leading: the first scope that runs in full is the one
// finish may stamp for leading. One the deadline also cut (cut, ctx's error
// once its other services ran) is not named unreachable alone: the budget
// note counts it too, since the deadline left more of it unread.
func (l *sweepLedger) skipped(scope string, cut error) {
	l.unread = append(l.unread, scope)
	if cut == nil {
		l.unreachable = append(l.unreachable, scope)
	}
}

// finish records one scope that ran; cut is ctx's error when it was done (nil
// if ctx had not ended). A cut scope is unread. One the collection deadline cut
// while it led the sweep (the first scope that ran, skipped regions aside)
// is stamped read all the same: it had the whole budget and still did not
// finish, and leaving its old stamp would put it first again every sweep, so
// no scope after it would ever be read. A cancellation (a
// shutdown, a cancelled job) says nothing about the scope's size, so a scope
// cancelled while leading keeps its stamp and leads again, and so do global
// services cut by their share (errGlobalServicesShare): they never had the
// whole budget.
func (l *sweepLedger) finish(scope string, cut error, led bool) {
	if cut != nil {
		l.unread = append(l.unread, scope)
	}
	if cut == nil || (led && errors.Is(cut, context.DeadlineExceeded)) {
		l.read = append(l.read, scope)
	}
}

// record puts the sweep's scopes in result; any unread scope makes the sweep
// partial.
func (l *sweepLedger) record(ctx context.Context, accountID string, durations map[string]time.Duration, result *collect.Result) {
	if len(l.unread) > 0 {
		log.FromContext(ctx).Warn().Str("account_id", accountID).Strs("unread", l.unread).
			Strs("unreachable", l.unreachable).
			Msg("these scopes were not fully read (the deadline, credentials that could not be obtained, or endpoints the collector could not reach) — sweep flagged partial")
		result.Partial = true
		result.UnreadScopes = l.unread
		result.UnreachableScopes = l.unreachable
	}
	result.ReadScopes = l.read
	result.ScopeDurations = durations
}
