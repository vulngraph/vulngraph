package finding

import (
	"net/url"
	"strings"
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

// The list and the clusters take the same check filters; an unknown category
// or provider is a 400, never a filter silently dropped.
func TestParseCheckFilters(t *testing.T) {
	for _, tc := range []struct {
		query   string
		want    Filter
		wantErr bool
	}{
		{"", Filter{}, false},
		{"category=audit&provider=gcp&q=+flow+log+", Filter{Category: "audit", Provider: "gcp", Search: "flow log"}, false},
		{"checks=a, b,,c", Filter{CheckIDIn: []string{"a", "b", "c"}}, false},
		{"category=logs", Filter{}, true},
		{"provider=azure", Filter{}, true},
		{"q=" + strings.Repeat("x", maxSearchLen+1), Filter{}, true},
		{"q=x", Filter{}, true},
		{"q=+x+", Filter{}, true},
		{"q=s3", Filter{Search: "s3"}, false},
		{"checks=" + strings.Repeat("c,", maxCheckIDs+1), Filter{}, true},
	} {
		t.Run(tc.query, func(t *testing.T) {
			q, err := url.ParseQuery(tc.query)
			require.NoError(t, err)
			for name, parse := range map[string]func(url.Values) (Filter, error){
				"list": ParseListFilter, "clusters": ParseClusterFilter,
			} {
				f, err := parse(q)
				if tc.wantErr {
					require.Error(t, err, name)
					continue
				}
				require.NoError(t, err, name)
				require.Equal(t, tc.want.Category, f.Category, name)
				require.Equal(t, tc.want.Provider, f.Provider, name)
				require.Equal(t, tc.want.Search, f.Search, name)
				require.Equal(t, tc.want.CheckIDIn, f.CheckIDIn, name)
			}
		})
	}
}

// Every category and provider name is a predicate the query can format: a
// rule whose placeholders do not match its columns would emit broken SQL.
func TestCheckFilterRulesFormat(t *testing.T) {
	for name := range checkCategories {
		conds, _ := identityConds(Filter{Category: name}, "f.check_id", "f.source")
		require.Len(t, conds, 1)
		require.NotContains(t, conds[0], "%!", name)
		require.Contains(t, conds[0], "f.check_id", name)
	}
	for name := range checkProviders {
		conds, _ := identityConds(Filter{Provider: name}, "f.check_id", "f.source")
		require.Len(t, conds, 1)
		require.NotContains(t, conds[0], "%!", name)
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
