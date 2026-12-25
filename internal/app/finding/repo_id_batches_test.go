package finding

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// An id set past one bounded query (500 ids) is read in batches; a set that
// fits stays one query.
func TestNeedsIDBatches(t *testing.T) {
	ids := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("%032d", i)
		}
		return out
	}
	require.False(t, needsIDBatches(Filter{}))
	require.False(t, needsIDBatches(Filter{IDIn: ids(500)}))
	require.True(t, needsIDBatches(Filter{IDIn: ids(501)}))
}

// The batches' pages merge in the page query's order (sort column, then id,
// in the sort's direction), so the merged page is the one one query returns.
func TestListOrderMatchesThePageQuery(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	fs := []Finding{
		{ID: "a", Score: 50, DetectedAt: t0, FirstDetectedAt: t0.Add(2 * time.Hour)},
		{ID: "b", Score: 90, DetectedAt: t0.Add(time.Hour), FirstDetectedAt: t0},
		{ID: "c", Score: 50, DetectedAt: t0.Add(2 * time.Hour), FirstDetectedAt: t0.Add(time.Hour)},
	}
	order := func(f Filter) []string {
		s := slices.Clone(fs)
		slices.SortStableFunc(s, listOrder(f))
		out := make([]string, len(s))
		for i, x := range s {
			out[i] = x.ID
		}
		return out
	}
	require.Equal(t, []string{"b", "c", "a"}, order(Filter{SortByScore: true}), "score DESC, id DESC")
	require.Equal(t, []string{"c", "b", "a"}, order(Filter{}), "detected_at DESC")
	require.Equal(t, []string{"a", "b", "c"}, order(Filter{OldestFirst: true}), "detected_at ASC")
	require.Equal(t, []string{"a", "c", "b"}, order(Filter{NewestFirstSeen: true}), "first_detected_at DESC")
}
