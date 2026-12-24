package asset

import (
	"encoding/base64"
	"sort"
	"strings"
	"time"
)

// DriftKey is an event's place in the drift feed, which is ordered by
// detected time, then asset id, then kind, all descending. A page continues
// strictly after the key of the last event it returned. The kind tells apart
// one asset's new_asset and new_exposure events detected at one instant.
type DriftKey struct {
	At      time.Time
	AssetID string
	Kind    DriftKind
}

// before reports whether k comes before o in the feed.
func (k DriftKey) before(o DriftKey) bool {
	if !k.At.Equal(o.At) {
		return k.At.After(o.At)
	}
	if k.AssetID != o.AssetID {
		return k.AssetID > o.AssetID
	}
	return k.Kind > o.Kind
}

// admitsEqual reports whether a query of one kind continuing after k
// includes a row with k's time and asset id: one of a kind that comes after
// k's in the feed.
func (k DriftKey) admitsEqual(kind DriftKind) uint8 {
	if kind < k.Kind {
		return 1
	}
	return 0
}

// IsZero reports a key that names no place: the start of the feed.
func (k DriftKey) IsZero() bool { return k.At.IsZero() && k.AssetID == "" && k.Kind == "" }

func keyOf(e DriftEvent) DriftKey {
	return DriftKey{At: e.DetectedAt, AssetID: e.AssetID, Kind: e.Kind}
}

// driftFeedEnd bounds a read that names no place: every event lies before it.
var driftFeedEnd = DriftKey{At: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)}

// DriftQuery is one bounded drift read. Since is the lookback from now;
// After, when set, continues the feed strictly after that key (a cursor, or
// an until time with no asset id, which keeps only events detected before
// it). Kind narrows the queries ("" is every kind). WithFindings adds each
// event's open-finding count.
type DriftQuery struct {
	Since        time.Duration
	Limit        int
	Kind         DriftKind
	After        DriftKey
	WithFindings bool
}

// bound is the key every event the read returns lies strictly after.
func (q DriftQuery) bound() DriftKey {
	if q.After.IsZero() {
		return driftFeedEnd
	}
	return q.After
}

// UntilKey is the place an until time puts in the feed: before every event
// detected at or after it.
func UntilKey(until time.Time) DriftKey { return DriftKey{At: until} }

// TighterBound returns whichever of a and b comes later in the feed; a zero
// key is no bound.
func TighterBound(a, b DriftKey) DriftKey {
	switch {
	case a.IsZero():
		return b
	case b.IsZero() || b.before(a):
		return a
	}
	return b
}

// pageDrift orders events as the feed does and cuts the page. cuts are the
// last rows of the source queries that returned as many rows as their limit:
// a source that was cut may hold more events after its last row, so only
// events up to the newest cut (the frontier) are complete. The page keeps
// those, at most limit of them. next is where the following page starts,
// zero when nothing is left: the frontier itself when it cut the page (so a
// page whose rows up to the frontier were all dropped as non-inventory still
// moves on), the last kept event when the limit cut it.
func pageDrift(events []DriftEvent, cuts []DriftKey, limit int) (page []DriftEvent, next DriftKey, truncated bool) {
	sort.SliceStable(events, func(i, j int) bool { return keyOf(events[i]).before(keyOf(events[j])) })
	if len(cuts) > 0 {
		frontier := cuts[0]
		for _, c := range cuts[1:] {
			if c.before(frontier) {
				frontier = c
			}
		}
		complete := 0
		for complete < len(events) && !frontier.before(keyOf(events[complete])) {
			complete++
		}
		events, truncated, next = events[:complete], true, frontier
	}
	if limit > 0 && len(events) > limit {
		events, truncated = events[:limit], true
		next = keyOf(events[len(events)-1])
	}
	return events, next, truncated
}

// EncodeDriftCursor is the opaque cursor for a key.
func EncodeDriftCursor(k DriftKey) string {
	return base64.RawURLEncoding.EncodeToString([]byte(k.At.UTC().Format(time.RFC3339Nano) + "\x00" + k.AssetID + "\x00" + string(k.Kind)))
}

// ParseDriftCursor reads a cursor EncodeDriftCursor made; anything else is
// ErrBadCursor.
func ParseDriftCursor(s string) (DriftKey, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return DriftKey{}, ErrBadCursor
	}
	parts := strings.Split(string(raw), "\x00")
	if len(parts) != 3 {
		return DriftKey{}, ErrBadCursor
	}
	t, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return DriftKey{}, ErrBadCursor
	}
	kind, ok := ParseDriftKind(parts[2])
	if !ok {
		return DriftKey{}, ErrBadCursor
	}
	return DriftKey{At: t, AssetID: parts[1], Kind: kind}, nil
}
