package finding

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNextCursor_OnlyAFullPageHasOne(t *testing.T) {
	page := func(n int) []Finding {
		out := make([]Finding, n)
		for i := range out {
			out[i] = Finding{ID: string(rune(rune("a"[0]) + rune(i))), Score: 5}
		}
		return out
	}
	require.Empty(t, NextCursor(page(1), Filter{Limit: 2}), "a short page is the last")
	require.Empty(t, NextCursor(nil, Filter{Limit: 2}))
	full := NextCursor(page(2), Filter{Limit: 2, SortByScore: true})
	require.Equal(t, EncodeCursor(Finding{ID: "b", Score: 5}, true), full)
	require.Empty(t, NextCursor(page(DefaultLimit-1), Filter{}), "an unset limit pages by DefaultLimit")
}
