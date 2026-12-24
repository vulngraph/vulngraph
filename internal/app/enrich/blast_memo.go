package enrich

import (
	"context"
	"errors"
	"sync"
)

// blastMemo holds one finding's blast-radius answer for one enrichment, so
// the scoring source and the must-fix assessment, which both size the same
// resource's reach, walk it once. It lives on the context prepare builds for
// that finding and dies with it: nothing carries it to another finding or
// another pass.
type blastMemo struct {
	mu   sync.Mutex
	done map[string]blastAnswer
}

type blastAnswer struct {
	n   int
	bd  *BlastBreakdown
	err error
}

type blastMemoKey struct{}

// withBlastMemo starts a fresh memo for one finding's enrichment.
func withBlastMemo(ctx context.Context) context.Context {
	return context.WithValue(ctx, blastMemoKey{}, &blastMemo{done: map[string]blastAnswer{}})
}

// blastMemoFrom returns the finding's memo, or nil outside an enrichment
// (a nil memo walks every time).
func blastMemoFrom(ctx context.Context) *blastMemo {
	m, _ := ctx.Value(blastMemoKey{}).(*blastMemo)
	return m
}

// count returns the memoized answer for resourceID, walking it once. A walk
// cut off by its context is not kept: a source's own timeout says nothing
// about the reach the next reader may still measure. The context is asked,
// not the error: a driver can surface the same deadline as a socket timeout.
func (m *blastMemo) count(ctx context.Context, resourceID string, walk func(context.Context, string) (int, *BlastBreakdown, error)) (int, *BlastBreakdown, error) {
	if m == nil {
		return walk(ctx, resourceID)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok := m.done[resourceID]; ok {
		return a.n, a.bd, a.err
	}
	n, bd, err := walk(ctx, resourceID)
	if ctx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		m.done[resourceID] = blastAnswer{n: n, bd: bd, err: err}
	}
	return n, bd, err
}
