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

// runScope runs one scope's collection and returns how long it took and why
// it was cut off, nil when it was not: ctx ended before it was done. That is
// read from ctx, not from failures reported through skip, because many
// collectors swallow an error or return a partial result without one. A scope
// that finished right at the deadline is then read again first next sweep,
// which costs nothing. The caller does not start a scope once ctx has ended.
func runScope(ctx context.Context, skip skipFunc, fn func(skip skipFunc)) (took time.Duration, cut error) {
	started := time.Now()
	fn(skip)
	return time.Since(started), ctx.Err()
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
// cancelled while leading keeps its stamp and leads again.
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
