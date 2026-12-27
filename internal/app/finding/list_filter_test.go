package finding

import (
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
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
		{"must_fix_class=unproven", "unproven", false},
		{"must_fix_class=controlled", "controlled", false},
		{"must_fix_class=unknown", MustFixClassUnknown, false},
		// An empty value was silently ignored and returned every finding.
		{"must_fix_class=", "", true},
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

// safe and must_fix take only true: must_fix=false returned must-fix findings
// as if it meant "not must-fix".
func TestParseListFilter_ClassFlagsTakeOnlyTrue(t *testing.T) {
	for _, raw := range []string{"must_fix=false", "safe=false", "must_fix=", "safe=1"} {
		q, err := url.ParseQuery(raw)
		require.NoError(t, err)
		_, err = ParseListFilter(q)
		require.Error(t, err, raw)
	}
	q, err := url.ParseQuery("must_fix=true&safe=true")
	require.NoError(t, err)
	f, err := ParseListFilter(q)
	require.NoError(t, err)
	require.True(t, f.MustFixOnly)
	require.True(t, f.SafeOnly)
}

// An ids value that names no id once split and trimmed is refused, as an empty
// one is: a caller passing an empty cluster's ids would get every finding.
func TestParseListFilter_IDsNamingNothingIsAnError(t *testing.T) {
	for _, raw := range []string{"ids=", "ids=,", "ids=+,+", "ids=,,,"} {
		q, err := url.ParseQuery(raw)
		require.NoError(t, err)
		_, err = ParseListFilter(q)
		require.Error(t, err, raw)
	}
	q, err := url.ParseQuery("ids=a,+b+,")
	require.NoError(t, err)
	f, err := ParseListFilter(q)
	require.NoError(t, err)
	require.Equal(t, []string{"a", "b"}, f.IDIn)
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
		{"provider=azure", Filter{Provider: "azure"}, false},
		{"provider=nosuch", Filter{}, true},
		{"q=" + strings.Repeat("x", maxSearchLen+1), Filter{}, true},
		{"q=x", Filter{}, true},
		{"q=+x+", Filter{}, true},
		{"q=s3", Filter{Search: "s3"}, false},
		// A blank search or an id list naming nothing dropped the filter and
		// returned every finding.
		{"q=++", Filter{}, true},
		{"checks=,", Filter{}, true},
		{"checks=+,+", Filter{}, true},
		{"checks=" + strings.Repeat("c,", maxCheckIDs+1), Filter{}, true},
	} {
		t.Run(tc.query, func(t *testing.T) {
			q, err := url.ParseQuery(tc.query)
			require.NoError(t, err)
			clusters := func(q url.Values) (Filter, error) {
				f, _, err := ParseClusterFilter(q)
				return f, err
			}
			for name, parse := range map[string]func(url.Values) (Filter, error){
				"list": ParseListFilter, "clusters": clusters,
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
		conds, _ := identityConds(Filter{Category: name}, "f.check_id", "f.source", "f.resource_id")
		require.Len(t, conds, 1)
		require.NotContains(t, conds[0], "%!", name)
		require.Contains(t, conds[0], "f.check_id", name)
	}
	for _, name := range ProviderNames() {
		conds, args := identityConds(Filter{Provider: name}, "f.check_id", "f.source", "f.resource_id")
		require.Len(t, conds, 1)
		require.NotContains(t, conds[0], "%!", name)
		require.Equal(t, strings.Count(conds[0], "?"), len(args), name)
	}
}

// The provider filter reads the real provider: the source when it names one,
// else the provider of the asset the finding is on (for a package, of what
// ships it). A check-id prefix decides only for a resource that resolves to
// no provider, and a CVE check id never
// makes a finding AWS (a GitHub repository's CVE counted under both).
func TestProviderCond_ReadsTheSourceOrTheAssetProvider(t *testing.T) {
	for _, tc := range []struct {
		provider    string
		wantSources []any
	}{
		{"aws", []any{"aws_cost_anomaly", "aws_guardduty"}},
		{"github", []any{"ghas_code_scanning", "ghas_secrets", "ci_access"}},
		{"gcp", []any{"gcp_scc"}},
	} {
		cond, args, ok := providerCond(tc.provider, "f.check_id", "f.source", "f.resource_id")
		require.True(t, ok)
		require.Equal(t, tc.wantSources, args[:len(tc.wantSources)], tc.provider)
		require.Contains(t, cond, "cityHash64(f.resource_id) IN (SELECT cityHash64(id) FROM assets WHERE provider IN (?)", tc.provider)
		// A package has no provider of its own: it is the provider's when an
		// asset of it ships the package over a fresh lineage edge.
		require.Contains(t, cond, "SELECT cityHash64(dst_id) FROM graph_edges WHERE edge_type IN ('runs_package', 'depends_on') AND dst_type = 'package' AND "+
			graphschema.EdgeFreshnessCond+" AND cityHash64(src_id) IN (SELECT cityHash64(id) FROM assets WHERE provider IN (?))", tc.provider)
		require.Contains(t, cond, "cityHash64(f.resource_id) NOT IN (SELECT cityHash64(id) FROM assets WHERE provider IN (", tc.provider)
		require.Equal(t, strings.Count(cond, "?"), len(args), tc.provider)
		require.Contains(t, args, any(tc.provider), tc.provider)
		require.NotContains(t, cond, "CVE", tc.provider)
		require.NotContains(t, cond, "supply", tc.provider)
		// The mixed-source branch excludes every single-provider source, so
		// a secret-scanning finding never lands under AWS by its asset.
		require.Contains(t, args, any("ghas_secrets"), tc.provider)
	}
	_, _, ok := providerCond("nope", "c", "s", "r")
	require.False(t, ok)
	_, err := ParseListFilter(url.Values{"provider": {"azure"}})
	require.NoError(t, err)

	// What no rule resolves (a package nothing ships, a CVE on a resource
	// never inventoried) is listed under unknown, never under no provider.
	cond, args, ok := providerCond(ProviderUnknown, "f.check_id", "f.source", "f.resource_id")
	require.True(t, ok)
	require.Contains(t, cond, "f.source NOT IN (")
	require.Contains(t, cond, "cityHash64(f.resource_id) NOT IN (SELECT cityHash64(id) FROM assets WHERE provider IN (")
	require.Contains(t, cond, "AND NOT (startsWith(f.check_id, ?)")
	require.Equal(t, strings.Count(cond, "?"), len(args))
	for _, pre := range []string{"aws-", "azure-", "cloudflare-", "gcp-", "github-", "google-", "k8s-", "oci-", "okta-"} {
		require.Contains(t, args, any(pre))
	}
	// unresolved is measured against the listed providers, so a provider
	// added to the inventory and not to the filter lands under unknown.
	for _, p := range listedProviders() {
		require.Contains(t, args, any(p))
	}
	// Every provider an asset carries is a filter value.
	for _, p := range asset.KnownProviders {
		if p != asset.ProviderUnattributed {
			require.True(t, ValidProvider(p), p)
		}
	}
	f, err := ParseListFilter(url.Values{"provider": {"unknown"}})
	require.NoError(t, err)
	require.Equal(t, ProviderUnknown, f.Provider)
}

// The full list query applies the class, not only the ranked shortcut: a
// newest-first page of one class must not return every class.
func TestListKeysQuery_FiltersOnTheMustFixClass(t *testing.T) {
	q, args, err := listKeysQuery(Filter{MustFixClass: "elevated"})
	require.NoError(t, err)
	require.Contains(t, q, "must_fix_class = ?")
	require.Contains(t, args, any("elevated"))

	// unknown selects the stored blank class: the bucket the summary names.
	q, args, err = listKeysQuery(Filter{MustFixClass: MustFixClassUnknown})
	require.NoError(t, err)
	require.Contains(t, q, "must_fix_class = ?")
	require.Contains(t, args, any(""))
	require.NotContains(t, args, any(MustFixClassUnknown))
}

// The summary's blank bucket is named unknown, the value the filter takes,
// and a class-less finding always carries a reason.
func TestMustFixUnknownIsNamedAndExplained(t *testing.T) {
	resp := NewSummaryResponse(Summary{ByMustFixClass: map[string]int{"": 20123, "elevated": 4}})
	require.Equal(t, map[string]int{MustFixClassUnknown: 20123, "elevated": 4}, resp.ByMustFixClass)

	enriched := time.Now()
	require.Equal(t, MustFixReasonUnstated, Finding{EnrichedAt: enriched}.MustFixReasonShown(),
		"enriched before the classifier named its unknowns: blank class, blank reason")
	require.Equal(t, MustFixReasonNotEnriched, Finding{}.MustFixReasonShown())
	require.Equal(t, "a truncated walk", Finding{EnrichedAt: enriched, MustFixReason: "a truncated walk"}.MustFixReasonShown())
	require.Empty(t, Finding{EnrichedAt: enriched, MustFixClass: "routine"}.MustFixReasonShown(), "a class speaks for itself")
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

// The Findings page offers every value the provider filter takes, so no
// provider's findings are reachable only through the API.
func TestFindingsPageListsEveryProvider(t *testing.T) {
	src, err := os.ReadFile("../../../frontend/src/routes/Findings.tsx")
	require.NoError(t, err)
	for _, p := range ProviderNames() {
		require.Contains(t, string(src), `{ value: "`+p+`", label:`, p)
	}
}
