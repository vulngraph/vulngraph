package finding

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestScoreCursor_CarriesTheWalkStart(t *testing.T) {
	start := time.UnixMilli(1_700_000_123_456).UTC()
	got, err := decodeCursor(EncodeScoreCursor(Finding{ID: "a|b", Score: 42}, start), true)
	require.NoError(t, err)
	require.Equal(t, uint8(42), got.score)
	require.Equal(t, "a|b", got.id)
	require.True(t, got.walkStart.Equal(start))

	legacy, err := decodeCursor(EncodeScoreCursor(Finding{ID: "x", Score: 1}, time.Time{}), true)
	require.NoError(t, err)
	require.True(t, legacy.walkStart.IsZero(), "an unknown start stays unknown")

	_, err = decodeCursor(EncodeScoreCursor(Finding{ID: "x", Score: 1}, start), false)
	require.ErrorIs(t, err, ErrBadCursor, "a score cursor never seeks a detected page")
	for _, bad := range []string{"t|1|x", "t|1|0|x", "t|1|-5|x", "t|999|5|x"} {
		_, err := decodeCursor(base64.RawURLEncoding.EncodeToString([]byte(bad)), true)
		require.ErrorIs(t, err, ErrBadCursor, bad)
	}
}

// rescoreRepo answers EnrichedSince and records the time it was asked about.
type rescoreRepo struct {
	Repo
	moved bool
	err   error
	asked []time.Time
}

func (r *rescoreRepo) EnrichedSince(_ context.Context, t time.Time) (bool, error) {
	r.asked = append(r.asked, t)
	return r.moved, r.err
}

func TestScoreOrderMoved(t *testing.T) {
	start := time.UnixMilli(1_700_000_000_000).UTC()
	cursor := EncodeScoreCursor(Finding{ID: "f", Score: 50}, start)
	for name, tc := range map[string]struct {
		f       Filter
		repo    rescoreRepo
		want    bool
		asks    bool
		wantErr bool
	}{
		"first page":           {f: Filter{SortByScore: true, WalkStart: start}},
		"detected order":       {f: Filter{NewestFirstSeen: true, Cursor: "c"}},
		"nothing re-scored":    {f: Filter{SortByScore: true, Cursor: cursor, WalkStart: start}, asks: true},
		"re-scored since":      {f: Filter{SortByScore: true, Cursor: cursor, WalkStart: start}, repo: rescoreRepo{moved: true}, want: true, asks: true},
		"start unknown":        {f: Filter{SortByScore: true, Cursor: cursor}, want: true},
		"check fails is error": {f: Filter{SortByScore: true, Cursor: cursor, WalkStart: start}, repo: rescoreRepo{err: errors.New("ch down")}, asks: true, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := NewService(&tc.repo).ScoreOrderMoved(t.Context(), tc.f)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tc.want, got)
			if tc.asks {
				// A re-score stamped at prepare time, before the walk began,
				// can land after it: the probe reaches back by the margin.
				require.Equal(t, []time.Time{start.Add(-scoreOrderMargin)}, tc.repo.asked)
				require.GreaterOrEqual(t, scoreOrderMargin, 7*time.Minute, "an enrich job's 5 minutes plus 2 minutes of clock skew")
			} else {
				require.Empty(t, tc.repo.asked)
			}
		})
	}
}

func TestCursor_RoundTrip_Score(t *testing.T) {
	f := Finding{ID: "f-1", Score: 73, DetectedAt: time.Unix(1700, 0)}
	got, err := decodeCursor(EncodeCursor(f, true), true)
	require.NoError(t, err)
	require.True(t, got.byScore)
	require.Equal(t, uint8(73), got.score)
	require.Equal(t, "f-1", got.id)
}

func TestCursor_RoundTrip_Detected(t *testing.T) {
	ts := time.Unix(1_700_000_123, 456).UTC()
	f := Finding{ID: "f-2", DetectedAt: ts}
	got, err := decodeCursor(EncodeCursor(f, false), false)
	require.NoError(t, err)
	require.False(t, got.byScore)
	require.True(t, got.ts.Equal(ts))
	require.Equal(t, "f-2", got.id)
}

func TestCursor_IDWithDelimiter(t *testing.T) {
	f := Finding{ID: "weird|id|with|pipes", Score: 5}
	got, err := decodeCursor(EncodeCursor(f, true), true)
	require.NoError(t, err)
	require.Equal(t, "weird|id|with|pipes", got.id)
}

func TestCursor_SortModeMismatch(t *testing.T) {
	// A token encoded for score sort must not decode under detected sort.
	_, err := decodeCursor(EncodeCursor(Finding{ID: "x", Score: 1}, true), false)
	require.ErrorIs(t, err, ErrBadCursor)
}

func TestCursor_Malformed(t *testing.T) {
	for _, bad := range []string{"", "!!!notbase64!!!", "b25lcGFydA" /* "onepart" */} {
		_, err := decodeCursor(bad, true)
		require.ErrorIs(t, err, ErrBadCursor, "token %q", bad)
	}
}

func TestStaleCursor_RoundTrip(t *testing.T) {
	ts := time.Unix(1_700_000_123, 456).UTC()
	f := Finding{ID: "f-3", EnrichedAt: ts}
	got, err := decodeStaleCursor(EncodeStaleCursor(f))
	require.NoError(t, err)
	require.True(t, got.ts.Equal(ts))
	require.Equal(t, "f-3", got.id)
}

// A detected_at-keyed (or score-keyed) token must never decode as a stale
// (enriched_at-keyed) one and vice versa — a mode mismatch here silently seeks
// the wrong column instead of erroring, which is worse than ErrBadCursor.
func TestStaleCursor_SortModeMismatch(t *testing.T) {
	_, err := decodeStaleCursor(EncodeCursor(Finding{ID: "x"}, false))
	require.ErrorIs(t, err, ErrBadCursor)

	_, err = decodeCursor(EncodeStaleCursor(Finding{ID: "x"}), false)
	require.ErrorIs(t, err, ErrBadCursor)
}
