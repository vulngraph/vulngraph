package finding

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseListFilter_MustFixClass(t *testing.T) {
	for _, tc := range []struct {
		query   string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"must_fix_class=must_fix", "must_fix", false},
		{"must_fix_class=elevated", "elevated", false},
		{"must_fix_class=contained", "contained", false},
		{"must_fix_class=routine", "routine", false},
		{"must_fix=true&must_fix_class=must_fix", "must_fix", false},
		{"must_fix_class=urgent", "", true},
		{"must_fix_class=MUST_FIX", "", true},
		{"must_fix=true&must_fix_class=routine", "", true},
	} {
		t.Run(tc.query, func(t *testing.T) {
			q, err := url.ParseQuery(tc.query)
			require.NoError(t, err)
			f, err := ParseListFilter(q)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, f.MustFixClass)
		})
	}
}

// The full list query applies the class, not only the ranked shortcut: a
// newest-first page of one class must not return every class.
func TestListKeysQuery_FiltersOnTheMustFixClass(t *testing.T) {
	q, args, err := listKeysQuery(Filter{MustFixClass: "elevated"})
	require.NoError(t, err)
	require.Contains(t, q, "must_fix_class = ?")
	require.Contains(t, args, any("elevated"))
}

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
