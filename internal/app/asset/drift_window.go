package asset

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"
)

// DriftWindowPresets are the lookbacks a window is read for: a requested
// lookback is rounded up to the next one (SnapDriftSince), so the cache and
// the shared reads hold at most one entry per preset.
var DriftWindowPresets = []time.Duration{
	time.Hour, 6 * time.Hour, 24 * time.Hour, 72 * time.Hour, 168 * time.Hour, 720 * time.Hour,
}

// SnapDriftSince rounds a lookback up to the next preset, at most the last.
func SnapDriftSince(d time.Duration) time.Duration {
	for _, p := range DriftWindowPresets {
		if d <= p {
			return p
		}
	}
	return DriftWindowPresets[len(DriftWindowPresets)-1]
}

// Drift window bounds. DriftWindowCeiling caps how many changes of one kind
// a window read holds; a kind with more makes the window incomplete, never
// complete.
const (
	DriftWindowCeiling = 20000
	driftWindowPage    = 2000
	driftWindowTTL     = 30 * time.Second
	driftWindowTimeout = 60 * time.Second
	driftWindowCached  = 8
	// driftCacheEvents caps the changes held across cached windows: past it
	// the older windows go, whatever their age.
	driftCacheEvents = 2 * DriftWindowCeiling
)

// ErrDriftContextUnread: the ClickHouse context of some changes could not be
// read, so their account, type and region are unknown. A window built from
// them would count blanks (and drop them for an account-limited caller), so
// it is refused instead.
var ErrDriftContextUnread = errors.New("asset: drift change context unread")

// driftWindowKinds are read one by one, the rare kinds first: a burst of
// first sightings fills only its own read, never the exposures'.
var driftWindowKinds = []DriftKind{DriftKindNewExposure, DriftKindRemovedExposure, DriftKindChanged, DriftKindNewAsset}

// DriftWindow is every change in a lookback window, newest first, each with
// its open-finding count, one event per (kind, asset): an asset two
// connectors read is one change. Since is the preset the window was read
// for. Complete is false when a kind held more than DriftWindowCeiling
// changes or a read stopped making progress; Events then holds what was read.
type DriftWindow struct {
	Events   []DriftEvent
	Complete bool
	Since    time.Duration
	ReadAt   time.Time
}

// Window reads the whole window for the lookback's preset, kind by kind and
// page by page, from the source Read uses. Concurrent readers of one preset
// share one read, and a read is cached for driftWindowTTL; a failed read is
// not cached.
func (s *DriftSource) Window(ctx context.Context, since time.Duration) (DriftWindow, error) {
	since = SnapDriftSince(since)
	now := s.clock()
	s.mu.Lock()
	if w, ok := s.windows[since]; ok && now().Sub(w.ReadAt) < driftWindowTTL {
		s.mu.Unlock()
		return w, nil
	}
	s.mu.Unlock()

	v, err, _ := s.reads.Do(since.String(), func() (any, error) {
		// The read is shared, so one caller going away must not fail the
		// others: it keeps the caller's values and has its own deadline.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), driftWindowTimeout)
		defer cancel()
		w, err := s.readWindow(rctx, since)
		if err != nil {
			return DriftWindow{}, err
		}
		s.store(w)
		return w, nil
	})
	if err != nil {
		return DriftWindow{}, fmt.Errorf("drift window: %w", err)
	}
	return v.(DriftWindow), nil
}

func (s *DriftSource) clock() func() time.Time {
	if s.now != nil {
		return s.now
	}
	return time.Now
}

func (s *DriftSource) readWindow(ctx context.Context, since time.Duration) (DriftWindow, error) {
	w := DriftWindow{Complete: true, Since: since, ReadAt: s.clock()()}
	for _, kind := range driftWindowKinds {
		events, complete, err := s.readKind(ctx, since, kind)
		if err != nil {
			return DriftWindow{}, err
		}
		w.Events = append(w.Events, events...)
		w.Complete = w.Complete && complete
	}
	sort.SliceStable(w.Events, func(i, j int) bool { return keyOf(w.Events[i]).before(keyOf(w.Events[j])) })
	return w, nil
}

// readKind reads one kind of the window, at most DriftWindowCeiling changes.
func (s *DriftSource) readKind(ctx context.Context, since time.Duration, kind DriftKind) ([]DriftEvent, bool, error) {
	var out []DriftEvent
	seen := map[string]bool{}
	q := DriftQuery{Since: since, Limit: driftWindowPage, Kind: kind, WithFindings: true}
	for {
		read, err := s.Read(ctx, q)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", kind, err)
		}
		if read.ContextFailed {
			return nil, false, fmt.Errorf("%s: %w", kind, ErrDriftContextUnread)
		}
		for _, e := range read.Events {
			if e.Kind != kind || seen[e.AssetID] {
				continue
			}
			if len(out) == DriftWindowCeiling {
				return out, false, nil
			}
			seen[e.AssetID] = true
			out = append(out, e)
		}
		switch {
		case read.Next.IsZero():
			return out, true, nil
		case read.Next.At.Equal(q.After.At) && read.Next.AssetID == q.After.AssetID && read.Next.Kind == q.After.Kind:
			// A page that does not move on would repeat forever; what it
			// left unread is unknown, so the window is not complete.
			return out, false, nil
		}
		q.After = read.Next
	}
}

// store caches a window. Lookbacks are presets, stale entries go on every
// store, and older windows go while the cache would hold more than
// driftCacheEvents changes, so it never holds more than driftWindowCached
// windows or driftCacheEvents changes. A window larger than the cap on its
// own is served to its readers and not cached.
func (s *DriftSource) store(w DriftWindow) {
	now := s.clock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(w.Events) > driftCacheEvents {
		return
	}
	if s.windows == nil {
		s.windows = map[time.Duration]DriftWindow{}
	}
	for k, old := range s.windows {
		if now().Sub(old.ReadAt) >= driftWindowTTL || len(s.windows) >= driftWindowCached {
			delete(s.windows, k)
		}
	}
	held := 0
	for _, old := range s.windows {
		held += len(old.Events)
	}
	for held+len(w.Events) > driftCacheEvents && len(s.windows) > 0 {
		var oldest time.Duration
		first := true
		for k, old := range s.windows {
			if first || old.ReadAt.Before(s.windows[oldest].ReadAt) {
				oldest, first = k, false
			}
		}
		held -= len(s.windows[oldest].Events)
		delete(s.windows, oldest)
	}
	s.windows[w.Since] = w
}
