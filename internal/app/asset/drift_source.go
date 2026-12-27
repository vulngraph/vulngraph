package asset

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// DriftSource reads drift events from Postgres when a pool is wired (it
// surfaces changed assets as well as new ones) and from ClickHouse alone
// otherwise. The HTTP handler and the estate overview share it.
type DriftSource struct {
	repo DriftRepo
	pool pgDriftPool // nil = ClickHouse-only fallback

	// windows caches Window reads by lookback for driftWindowTTL, so one
	// page view (groups, a group's members, the flat list) reads the window
	// once and the REST view and MCP tool, which share this source, count
	// the same changes.
	mu      sync.Mutex
	windows map[time.Duration]DriftWindow
	now     func() time.Time
}

// NewDriftSource constructs a DriftSource over repo and an optional pool.
func NewDriftSource(repo *CHRepo, pool pgDriftPool) *DriftSource {
	return &DriftSource{repo: repo, pool: pool}
}

// Events returns inventory changes within since, newest first, at most limit,
// each with its open-finding count.
func (s *DriftSource) Events(ctx context.Context, since time.Duration, limit int) ([]DriftEvent, error) {
	read, err := s.Read(ctx, DriftQuery{Since: since, Limit: limit, WithFindings: true})
	if err != nil {
		return nil, err
	}
	return read.Events, nil
}

// KindRead is Events narrowed to one kind ("" is every kind) by the queries
// themselves, so the limit applies to that kind alone, and it reports whether
// the read hit its limit.
func (s *DriftSource) KindRead(ctx context.Context, since time.Duration, limit int, kind DriftKind) (DriftRead, error) {
	return s.Read(ctx, DriftQuery{Since: since, Limit: limit, Kind: kind, WithFindings: true})
}

// Recent is Events without the per-event findings lookup, and it reports
// whether the read hit its limit. It serves callers that only count and name
// the changes.
func (s *DriftSource) Recent(ctx context.Context, since time.Duration, limit int) (DriftRead, error) {
	return s.Read(ctx, DriftQuery{Since: since, Limit: limit})
}

// RecentKind is Recent narrowed to one kind by the queries themselves, so the
// limit applies to that kind alone.
func (s *DriftSource) RecentKind(ctx context.Context, since time.Duration, limit int, kind DriftKind) (DriftRead, error) {
	return s.Read(ctx, DriftQuery{Since: since, Limit: limit, Kind: kind})
}

// Read is one page of the drift feed: q.After continues it, and the read's
// Next is where the following page starts.
func (s *DriftSource) Read(ctx context.Context, q DriftQuery) (DriftRead, error) {
	var (
		read DriftRead
		err  error
	)
	if s.pool != nil {
		read, err = s.repo.ReadPGDrift(ctx, s.pool, q)
	} else {
		read, err = s.repo.ReadDrift(ctx, q)
	}
	if err != nil {
		return DriftRead{}, fmt.Errorf("drift events: %w", err)
	}
	return read, nil
}

// Drift window bounds. DriftWindowCeiling caps how many changes one window
// read holds; a window with more reads as incomplete, never as complete.
const (
	DriftWindowCeiling = 20000
	driftWindowPage    = 2000
	driftWindowTTL     = 30 * time.Second
	driftWindowTimeout = 60 * time.Second
	driftWindowCached  = 8
)

// DriftWindow is every change in a lookback window, newest first, each with
// its open-finding count, one event per (kind, asset): an asset two
// connectors read is one change. Complete is false when the window held more
// than DriftWindowCeiling changes; Events then holds the newest of them.
type DriftWindow struct {
	Events   []DriftEvent
	Complete bool
	ReadAt   time.Time
}

// Window reads the whole window, page by page, from the source Read uses.
func (s *DriftSource) Window(ctx context.Context, since time.Duration) (DriftWindow, error) {
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	s.mu.Lock()
	if w, ok := s.windows[since]; ok && now().Sub(w.ReadAt) < driftWindowTTL {
		s.mu.Unlock()
		return w, nil
	}
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, driftWindowTimeout)
	defer cancel()
	w := DriftWindow{Complete: true, ReadAt: now()}
	seen := map[DriftKey]bool{}
	q := DriftQuery{Since: since, Limit: driftWindowPage, WithFindings: true}
	for {
		read, err := s.Read(ctx, q)
		if err != nil {
			return DriftWindow{}, fmt.Errorf("drift window: %w", err)
		}
		for _, e := range read.Events {
			k := DriftKey{AssetID: e.AssetID, Kind: e.Kind}
			if seen[k] {
				continue
			}
			if len(w.Events) == DriftWindowCeiling {
				w.Complete = false
				break
			}
			seen[k] = true
			w.Events = append(w.Events, e)
		}
		// A page that does not move on would repeat forever.
		if !w.Complete || read.Next.IsZero() || (read.Next.At.Equal(q.After.At) && read.Next.AssetID == q.After.AssetID && read.Next.Kind == q.After.Kind) {
			break
		}
		q.After = read.Next
	}

	s.mu.Lock()
	if s.windows == nil {
		s.windows = map[time.Duration]DriftWindow{}
	}
	// Lookbacks are caller-chosen, so stale entries go on every store and
	// the cache never holds more than driftWindowCached of them.
	for k, old := range s.windows {
		if now().Sub(old.ReadAt) >= driftWindowTTL || len(s.windows) >= driftWindowCached {
			delete(s.windows, k)
		}
	}
	s.windows[since] = w
	s.mu.Unlock()
	return w, nil
}
