package aws

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type skipFunc = func(err error, region, what string)

// sweepScopes is the order one sweep reads its scopes in. The plain order is
// the regions as listed, then global services (withGlobal). The scopes the
// previous sweep left unread (cfg's collect.UnreadScopesConfigKey, which sync
// stores between sweeps) come first, in the order that sweep recorded them,
// so a sweep that always ends at the deadline does not leave the same tail
// unread every time. A recorded scope this sweep does not have is dropped.
func sweepScopes(cfg map[string]string, regions []string, withGlobal bool) []string {
	plain := slices.Clone(regions)
	if withGlobal {
		plain = append(plain, globalServicesScope)
	}
	out := make([]string, 0, len(plain))
	for s := range strings.SplitSeq(cfg[collect.UnreadScopesConfigKey], ",") {
		if s = strings.TrimSpace(s); slices.Contains(plain, s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, s := range plain {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// sweepUnread is what a sweep's deadline left unread: the scope it cut off
// midway (regions run one at a time, so at most one region, or global
// services) and the scopes it never let start.
type sweepUnread struct {
	cut, notStarted []string
}

// scopes lists the unread scopes in the order the next sweep should read them:
// the ones that never started before the one cut midway. A scope that stalls is
// cut midway every time, so leading with it would spend each sweep's budget on
// it and leave every scope behind it unread for good.
func (u sweepUnread) scopes() []string {
	return append(slices.Clone(u.notStarted), u.cut...)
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

// recordUnread records what the sweep left unread: the sweep is partial and
// the result names the scopes, in the order the next sweep should read them.
func recordUnread(ctx context.Context, accountID string, unread sweepUnread, durations map[string]time.Duration, result *collect.Result) {
	if scopes := unread.scopes(); len(scopes) > 0 {
		log.FromContext(ctx).Warn().Str("account_id", accountID).Strs("unread", scopes).
			Msg("collection stopped by its deadline; these scopes were not fully read — sweep flagged partial")
		result.Partial = true
		result.UnreadScopes = scopes
	}
	result.ScopeDurations = durations
}
