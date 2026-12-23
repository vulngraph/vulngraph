package aws

import (
	"context"
	"slices"
	"sync/atomic"
	"time"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type skipFunc = func(err error, region, what string)

// sweepScopes is the order one sweep reads its scopes in: least recently read
// in full first (cfg's collect.ScopeReadsConfigKey, which sync keeps between
// sweeps), a scope never read in full before all others, ties in the plain
// order — the regions as listed, then global services (withGlobal). Each sweep
// reads at least the oldest scopes it has time for, so a sweep that always
// ends at the deadline still reads every scope in turn, none left unread for
// more than about N/k sweeps (N scopes, k read per sweep). A scope that stalls
// stays oldest and leads every sweep, but awsReadTimeout bounds what it costs.
func sweepScopes(cfg map[string]string, regions []string, withGlobal bool) []string {
	out := slices.Clone(regions)
	if withGlobal {
		out = append(out, globalServicesScope)
	}
	reads := collect.DecodeScopeReads(cfg[collect.ScopeReadsConfigKey])
	slices.SortStableFunc(out, func(a, b string) int { return reads[a].Compare(reads[b]) })
	return out
}

// deadlineCut records whether any failure arrived after ctx had ended, i.e.
// whether the scope was cut off rather than merely failing.
type deadlineCut struct{ hit atomic.Bool }

func (d *deadlineCut) observe(ctx context.Context) {
	if ctx.Err() != nil {
		d.hit.Store(true)
	}
}

// runScope runs one scope's collection and reports whether the deadline cut it
// off midway: it failed after ctx had ended. fn gets a skip that notes that.
// The caller does not start a scope once ctx has ended.
func runScope(ctx context.Context, skip skipFunc, fn func(skip skipFunc)) (cutOff bool, took time.Duration) {
	started := time.Now()
	var cut deadlineCut
	fn(func(err error, region, what string) {
		cut.observe(ctx)
		skip(err, region, what)
	})
	return cut.hit.Load(), time.Since(started)
}

// recordScopes records which scopes the sweep read in full and which its
// deadline left unread; any unread scope makes the sweep partial.
func recordScopes(ctx context.Context, accountID string, read, unread []string, durations map[string]time.Duration, result *collect.Result) {
	if len(unread) > 0 {
		log.FromContext(ctx).Warn().Str("account_id", accountID).Strs("unread", unread).
			Msg("collection stopped by its deadline; these scopes were not fully read — sweep flagged partial")
		result.Partial = true
		result.UnreadScopes = unread
	}
	result.ReadScopes = read
	result.ScopeDurations = durations
}
