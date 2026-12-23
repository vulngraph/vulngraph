package aws

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type skipFunc = func(err error, region, what string)

// unreadMemory remembers, per connector, the scopes the last sweep's deadline
// cut off. Regions run in a fixed order with global services last, so without
// it a sweep that always ends at the deadline would never read the same tail:
// that tail's edges age out. The next sweep starts with what was left unread.
// It lives in the collector, like the inventory cache: a restart forgets it and
// the sweep then runs in the plain order.
type unreadMemory struct {
	mu sync.Mutex
	by map[string][]string
}

func (m *unreadMemory) set(connectorID string, unread []string) {
	if connectorID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(unread) == 0 {
		delete(m.by, connectorID)
		return
	}
	if m.by == nil {
		m.by = map[string][]string{}
	}
	m.by[connectorID] = unread
}

func (m *unreadMemory) get(connectorID string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.by[connectorID]
}

// plan orders a sweep: the connector's id, its regions with the ones the last
// sweep left unread first, and whether global services (unread last time) go
// before the regions instead of after.
func (m *unreadMemory) plan(cfg map[string]string, regions []string) (connectorID string, ordered []string, globalFirst bool) {
	connectorID = cfg[collect.ConnectorIDConfigKey]
	prev := m.get(connectorID)
	return connectorID, unreadFirst(regions, prev), slices.Contains(prev, globalServicesScope)
}

// unreadFirst returns regions with the previously unread ones first, each
// group in its original order.
func unreadFirst(regions, unread []string) []string {
	out := make([]string, 0, len(regions))
	for _, r := range regions {
		if slices.Contains(unread, r) {
			out = append(out, r)
		}
	}
	for _, r := range regions {
		if !slices.Contains(unread, r) {
			out = append(out, r)
		}
	}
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

// runScope runs one scope's collection unless ctx has already ended, and
// reports whether the scope was cut off: never started, or it failed after the
// deadline. fn gets a skip that notes the latter.
func runScope(ctx context.Context, skip skipFunc, fn func(skip skipFunc)) (cutOff bool, took time.Duration) {
	started := time.Now()
	if ctx.Err() != nil {
		return true, 0
	}
	var cut deadlineCut
	fn(func(err error, region, what string) {
		cut.observe(ctx)
		skip(err, region, what)
	})
	return cut.hit.Load(), time.Since(started)
}

// finish records what the sweep left unread: the sweep is partial, the result
// names the scopes, and the next sweep starts with them.
func (m *unreadMemory) finish(ctx context.Context, connectorID, accountID string, unread []string, durations map[string]time.Duration, result *collect.Result) {
	if len(unread) > 0 {
		log.FromContext(ctx).Warn().Str("account_id", accountID).Strs("unread", unread).
			Msg("collection stopped by its deadline; these scopes were not fully read — sweep flagged partial")
		result.Partial = true
		result.UnreadScopes = unread
	}
	result.ScopeDurations = durations
	m.set(connectorID, unread)
}
