package asset

import (
	"encoding/base64"
	"sort"
	"strings"
	"time"
)

// DriftKey is an event's place in the drift feed, which is ordered by
// detected time and then asset id, both descending. A page continues strictly
// after the key of the last event it returned.
type DriftKey struct {
	At      time.Time
	AssetID string
}

// before reports whether k comes before o in the feed: newer, or as new
// with a greater asset id.
func (k DriftKey) before(o DriftKey) bool {
	if !k.At.Equal(o.At) {
		return k.At.After(o.At)
	}
	return k.AssetID > o.AssetID
}

// IsZero reports a key that names no place: the start of the feed.
func (k DriftKey) IsZero() bool { return k.At.IsZero() && k.AssetID == "" }

func keyOf(e DriftEvent) DriftKey { return DriftKey{At: e.DetectedAt, AssetID: e.AssetID} }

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
// events up to the newest cut are complete. The page keeps those, at most
// limit of them, and next is the key of its last event when anything is left
// to read, zero otherwise.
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
		events, truncated = events[:complete], true
	}
	if limit > 0 && len(events) > limit {
		events, truncated = events[:limit], true
	}
	if truncated && len(events) > 0 {
		next = keyOf(events[len(events)-1])
	}
	return events, next, truncated
}

// EncodeDriftCursor is the opaque cursor for a key.
func EncodeDriftCursor(k DriftKey) string {
	return base64.RawURLEncoding.EncodeToString([]byte(k.At.UTC().Format(time.RFC3339Nano) + "\x00" + k.AssetID))
}

// ParseDriftCursor reads a cursor EncodeDriftCursor made; anything else is
// ErrBadCursor.
func ParseDriftCursor(s string) (DriftKey, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return DriftKey{}, ErrBadCursor
	}
	at, id, ok := strings.Cut(string(raw), "\x00")
	if !ok {
		return DriftKey{}, ErrBadCursor
	}
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return DriftKey{}, ErrBadCursor
	}
	return DriftKey{At: t, AssetID: id}, nil
}
