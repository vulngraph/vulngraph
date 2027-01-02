package finding

import (
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// TestListKeysQueryStaysNarrow is the signal for the two-phase List.
//
// The defect it exists to prevent is not "the query is ugly", it is that
// List's filters are post-aggregation HAVINGs, so ClickHouse builds argMax state
// for EVERY id in `findings` before any predicate prunes. With the full
// 27-column set that state carries the long String columns and can reach
// multiple GiB per page at large scale, enough to exceed ClickHouse's per-query
// memory limit (code 241) and fail the enrich sweep. LIMIT bounds the result,
// not the aggregation — so the only thing that bounds the aggregation is the
// column list, and this test is what keeps it bounded.
//
// Adding a wide column back to selectFindingKeysArgMax — the single easiest way
// to reintroduce the bug, because it is exactly what "just also return the
// title" looks like in review — fails here.
func TestListKeysQueryStaysNarrow(t *testing.T) {
	// The enrich sweep's own phase-1 page: the filter most exposed to the
	// per-query memory limit.
	q, _, err := listKeysQuery(Filter{Unenriched: true, Severity: SeverityMedium})
	require.NoError(t, err)

	for _, col := range listWideColumns {
		require.NotContainsf(t, q, "argMax("+col,
			"listKeysQuery aggregates %q. Every column here is argMax state held for all "+
				"finding ids before the HAVING can prune, and the long String columns "+
				"multiply the page's memory several times over. Filter/sort columns only — "+
				"ByIDs hydrates the rest for the ≤200 ids that survive.", col)
	}
	require.NotContains(t, q, selectFindingsArgMax,
		"the wide read form must not be the page-selection query; that is the bug")

	// Only `id` is projected: the key columns exist to be filtered and sorted on.
	require.True(t, strings.HasPrefix(q, "SELECT id FROM ("),
		"phase one must project only id, got: %s", q)
}

// TestListKeysQueryCarriesEveryFilterAndSortColumn is the other half: narrowing
// the column set is only safe while every column a filter or sort references is
// still aggregated. Dropping one would not fail loudly in Go — it would emit SQL
// referencing an alias that no longer exists and fail at ClickHouse, at runtime,
// for whichever filter combination happened to use it.
//
// score/safety_class/must_fix_class/enriched_at now come
// from the fe join rather than argMax(col, synced_at) on findings directly —
// severity/detected_at/resolved_at (not enrich:"output" fields) still do.
func TestListKeysQueryCarriesEveryFilterAndSortColumn(t *testing.T) {
	// Every filter field set at once, so every conditional branch of
	// listKeysQuery contributes its predicate.
	all := Filter{
		Severity: SeverityHigh, MinScore: 10, SafeOnly: true, MustFixOnly: true,
		Unenriched: true, IncludeResolved: false,
	}
	q, _, err := listKeysQuery(all)
	require.NoError(t, err)

	for _, col := range []string{"severity", "detected_at", "resolved_at"} {
		require.Containsf(t, q, "argMax(f."+col+", f.synced_at) AS "+col,
			"%q is referenced post-aggregation but not aggregated — the emitted SQL "+
				"would reference a missing alias and fail at ClickHouse, not here", col)
	}
	for _, col := range []string{"score", "safety_class", "must_fix_class"} {
		require.Containsf(t, q, "fe."+col+" AS "+col,
			"%q must be selected from the finding_enrichment join AND explicitly re-aliased — "+
				"unlike selectFindingsArgMax/selectFindingByID, this query's outer wrapper "+
				"(listKeysQuery's \"SELECT id FROM (...) ORDER BY\") can't resolve a bare "+
				"qualified fe.%s reference by name; against ClickHouse this fails with "+
				"'Unknown expression identifier' without the explicit AS", col, col)
	}
	require.Contains(t, q, "fe.enr_at AS enriched_at")
}

// TestListKeysQuerySortsOutsideTheAggregation pins the ORDER BY/LIMIT placement.
// Inside the aggregation the sort runs over one argMax state per id in the whole
// table; outside it, over only the rows the HAVING kept.
func TestListKeysQuerySortsOutsideTheAggregation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		f     Filter
		order string
	}{
		{"default", Filter{}, ") ORDER BY detected_at DESC, id DESC LIMIT ?"},
		{"by score", Filter{SortByScore: true}, ") ORDER BY score DESC, id DESC LIMIT ?"},
		{"stale first", Filter{StaleFirst: true}, ") ORDER BY enriched_at ASC, id ASC LIMIT ?"},
		{"oldest first", Filter{OldestFirst: true}, ") ORDER BY detected_at ASC, id ASC LIMIT ?"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q, _, err := listKeysQuery(tc.f)
			require.NoError(t, err)
			require.Contains(t, q, tc.order,
				"the sort must follow the closing paren of the aggregation subquery")
			require.NotContains(t, q, "GROUP BY id ORDER BY",
				"sorting inside the aggregation is the shape this split exists to remove")
		})
	}
}

// TestListKeysQuerySplitsFiltersAcrossWhereAndHaving pins the split the narrow
// column set depends on: resource and check filters discover candidates before
// grouping and verify the winning row afterward.
func TestListKeysQuerySplitsFiltersAcrossWhereAndHaving(t *testing.T) {
	q, args, err := listKeysQuery(Filter{
		Source: "aws", ResourceID: "arn:x", CheckID: "aws-1", Severity: SeverityHigh, MinScore: 1,
	})
	require.NoError(t, err)

	groupByIdx := strings.Index(q, " GROUP BY f.id")
	require.Greater(t, groupByIdx, -1, "findings must collapse by global ID before the enrichment join")
	where := q[:groupByIdx]
	having := q[groupByIdx:]
	require.Less(t, groupByIdx, strings.Index(q, "JOIN ("))
	require.NotContains(t, q, "GROUP BY f.id, fe.", "enrichment fields must not expand per-finding aggregation keys")

	for _, c := range []string{"f.source = ?", "f.resource_id = ?", "f.check_id = ?"} {
		require.Containsf(t, where, c, "%q should prune candidate discovery before aggregation", c)
	}
	require.Contains(t, having, "severity = ?",
		"severity is rewritten on re-observation (a genuine change is never blocked by "+
			"pinFirstDetectedAt's narrow KEV-oscillation guard), so a pre-aggregation "+
			"filter would match whichever historical version satisfied it")
	require.NotContains(t, where, "severity = ?")

	require.Contains(t, having, "HAVING argMax(f.resource_id = ? AND f.check_id = ?, f.synced_at)")
	require.Equal(t, []any{
		"aws", "aws", "arn:x", "aws-1", // source scope and historical candidates
		"arn:x", "aws-1", // winning version
		"arn:x", "aws-1", // enrichment candidate scope
		string(SeverityHigh), uint8(1), // HAVING: severity, score
		DefaultLimit,
	}, args)
}

// TestListKeysQueryCVEInPrunesPreAggregation is the KEV worker's own filter:
// the fix for refresh_kev's ClickHouse timeout, which listAll's unfiltered
// per-source scan (every open finding of the source, fully re-aggregated on
// every one of many pagination pages, because the GROUP BY runs before
// ORDER BY/LIMIT) can hit on a large catalog.
// Current-state validation must also reject a subsequently cleared CVE.
func TestListKeysQueryCVEInPrunesPreAggregation(t *testing.T) {
	q, args, err := listKeysQuery(Filter{Source: "supply_chain", CVEIn: []string{"cve-2021-44228", "CVE-2024-0001"}})
	require.NoError(t, err)

	groupByIdx := strings.Index(q, " GROUP BY f.id")
	require.Greater(t, groupByIdx, -1)
	where := q[:groupByIdx]

	require.Contains(t, where,
		"(upper(f.check_id) IN (?, ?) OR upper(f.tags['cve']) IN (?, ?))",
		"must discover candidate IDs before grouping, "+
			"matching kev.findingCVE's own two-lineage check_id/tags['cve'] match")

	// Args upper-cased to match kev.Catalog's own upper-casing (case-insensitive
	// lookup) — and doubled, once for the check_id IN, once for the tags IN.
	require.Equal(t, []any{
		"supply_chain", "supply_chain", // base and candidate source
		"CVE-2021-44228", "CVE-2024-0001", // candidate check and tag
		"CVE-2021-44228", "CVE-2024-0001",
		"CVE-2021-44228", "CVE-2024-0001", // check_id IN
		"CVE-2021-44228", "CVE-2024-0001", // tags['cve'] IN
		DefaultLimit,
	}, args)
}

// A caller that passes lowercase or mixed-case CVE ids (kev.Catalog itself
// never does — NewCatalog upper-cases on construction — but nothing enforces
// that at this layer) must still match, since the SQL upper()s both sides.
func TestListKeysQueryCVEInIsCaseInsensitive(t *testing.T) {
	q, args, err := listKeysQuery(Filter{CVEIn: []string{"cve-2021-44228"}})
	require.NoError(t, err)
	require.Contains(t, q, "upper(f.check_id)")
	require.Contains(t, q, "upper(f.tags['cve'])")
	require.Contains(t, args, "CVE-2021-44228")
	require.NotContains(t, args, "cve-2021-44228",
		"the lowercase input must be upper-cased before becoming a bind arg, not passed through raw")
}

func TestListKeysQueryCVEInEmptyAddsNoPredicate(t *testing.T) {
	q, _, err := listKeysQuery(Filter{Source: "supply_chain"})
	require.NoError(t, err)
	require.NotContains(t, q, "tags['cve']", "an empty/nil CVEIn must not add a predicate at all")
}

// Every filter field must explicitly decide whether page selection needs
// enrichment. Otherwise a new score/routing filter could silently lose its join.
func TestListKeysQueryJoinsOnlyWhenNeeded(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cases := map[string]struct {
		value any
		join  bool
	}{
		"Source": {"source", false}, "Severity": {SeverityHigh, false},
		"ResourceID": {"resource", false}, "ResourceIDs": {[]string{"resource"}, false}, "CheckID": {"check", false},
		"MinScore": {uint8(1), true}, "SortByScore": {true, true},
		"SafeOnly": {true, true}, "MustFixOnly": {true, true}, "MustFixClass": {"elevated", true}, "Unenriched": {true, true},
		// OwnerIn is inert without Owner.
		"Owner": {"team", true}, "OwnerIn": {[]string{"team"}, false}, "Environment": {"prod", true}, "StaleFirst": {true, true},
		"EnrichedBefore": {now, true},
		"OldestFirst":    {true, false}, "IncludeResolved": {true, false}, "NewestFirstSeen": {true, false},
		"DetectedAfter": {now, false}, "DetectedBefore": {now, false},
		"Limit": {10, false}, "Cursor": {EncodeCursor(Finding{ID: "id", DetectedAt: now}, false), false},
		"CVEIn": {[]string{"CVE-2024-0001"}, false}, "ResourceAccountIn": {[]string{"111"}, false},
		"CheckIDIn": {[]string{"check"}, false}, "IDIn": {[]string{"f1"}, false}, "Category": {"audit", false},
		"Provider": {"gcp", false}, "Search": {"flow log", false},
		"LiveOnly": {true, false}, "ExcludedScopes": {[]ExcludedScope{{ConnectorID: "c", Region: "r"}}, false}, "WalkStart": {now, false},
	}
	require.Len(t, cases, reflect.TypeFor[Filter]().NumField(), "classify every filter's enrichment dependency")
	q, _, err := listKeysQuery(Filter{})
	require.NoError(t, err)
	require.NotContains(t, q, "finding_enrichment", "an ordinary page must not aggregate unrelated enrichments")
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var f Filter
			reflect.ValueOf(&f).Elem().FieldByName(name).Set(reflect.ValueOf(tc.value))
			if f.LiveOnly {
				f.CheckID = "check" // live_only is refused without one
			}
			q, _, err := listKeysQuery(f)
			require.NoError(t, err)
			require.Equal(t, tc.join, strings.Contains(q, "finding_enrichment"), "query: %s", q)
		})
	}
}

func TestListMergeJoinIsLimitedToUnfilteredScorePages(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cases := map[string]struct {
		value any
		merge bool
	}{
		"Source": {"source", false}, "Severity": {SeverityHigh, false},
		"ResourceID": {"resource", false}, "ResourceIDs": {[]string{"resource"}, false}, "CheckID": {"check", false},
		"MinScore": {uint8(1), false}, "SortByScore": {false, false},
		"SafeOnly": {true, false}, "MustFixOnly": {true, false}, "MustFixClass": {"elevated", false}, "Unenriched": {true, false},
		"Owner": {"team", false}, "OwnerIn": {[]string{"team"}, true}, "Environment": {"prod", false}, "StaleFirst": {true, false},
		"EnrichedBefore": {now, false}, "OldestFirst": {true, false}, "IncludeResolved": {true, false}, "NewestFirstSeen": {true, true},
		"DetectedAfter": {now, false}, "DetectedBefore": {now, false},
		"Limit": {25, true}, "Cursor": {EncodeCursor(Finding{ID: "id", Score: 40}, true), true},
		"CVEIn": {[]string{"CVE-2024-0001"}, false}, "ResourceAccountIn": {[]string{"111"}, false},
		"CheckIDIn": {[]string{"check"}, false}, "IDIn": {[]string{"f1"}, false}, "Category": {"audit", false},
		"Provider": {"gcp", false}, "Search": {"flow log", false},
		"LiveOnly": {true, false}, "ExcludedScopes": {[]ExcludedScope{{ConnectorID: "c", Region: "r"}}, true}, "WalkStart": {now, true},
	}
	require.Len(t, cases, reflect.TypeFor[Filter]().NumField(), "classify new filters before extending the merge policy")
	require.True(t, unfilteredScorePage(Filter{SortByScore: true}))
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := Filter{SortByScore: true}
			reflect.ValueOf(&f).Elem().FieldByName(name).Set(reflect.ValueOf(tc.value))
			require.Equal(t, tc.merge, unfilteredScorePage(f))
		})
	}
}

// The web UI's list sends no ?limit=, so the shortcut must plan for the
// effective page size rather than decline a zero limit. Its landing views are
// filtered ("Must fix" sends must_fix, "Start here" safe + min_score), so the
// enrichment-side filters must plan too.
func TestRankedPagePlan(t *testing.T) {
	cursor := EncodeCursor(Finding{ID: "id", Score: 40}, true)
	open := func(limit, candidates int) rankedPlan {
		return rankedPlan{limit: limit, candidates: candidates, match: rankedPositiveScore}
	}
	filtered := func(match string, args ...any) rankedPlan {
		return rankedPlan{limit: DefaultLimit, candidates: 2 * DefaultLimit, match: match, args: args, exhaustible: true}
	}
	cases := map[string]struct {
		f    Filter
		plan rankedPlan
		ok   bool
	}{
		"no limit uses the default page":  {Filter{SortByScore: true}, open(DefaultLimit, 2*DefaultLimit), true},
		"small limit keeps the base size": {Filter{SortByScore: true, Limit: 25}, open(25, rankedPageCandidates), true},
		"later page without a limit":      {Filter{SortByScore: true, Cursor: cursor}, open(DefaultLimit, 2*DefaultLimit), true},
		"mid limit doubles its sample":    {Filter{SortByScore: true, Limit: 129}, open(129, 258), true},
		"limit above the cap is clamped":  {Filter{SortByScore: true, Limit: DefaultLimit + 1}, open(DefaultLimit, 2*DefaultLimit), true},
		"must fix landing view":           {Filter{SortByScore: true, MustFixOnly: true}, filtered("must_fix_class = 'must_fix'"), true},
		"one urgency class":               {Filter{SortByScore: true, MustFixClass: "elevated"}, filtered("must_fix_class = ?", "elevated"), true},
		"start here landing view": {Filter{SortByScore: true, SafeOnly: true, MinScore: 40},
			filtered("score >= ? AND safety_class = 'safe'", uint8(40)), true},
		"score band":  {Filter{SortByScore: true, MinScore: 60}, filtered("score >= ?", uint8(60)), true},
		"owner team":  {Filter{SortByScore: true, Owner: "payments"}, filtered("if(match(owner_team, ?), splitByChar('@', owner_team)[1], owner_team) IN (?)", asset.OwnerEmailPattern, "payments"), true},
		"unowned":     {Filter{SortByScore: true, Owner: OwnerUnowned}, filtered("owner_source = 'none'"), true},
		"environment": {Filter{SortByScore: true, Environment: "prod"}, filtered("environment = ?", "prod"), true},
		"every enrichment filter": {Filter{SortByScore: true, MinScore: 1, SafeOnly: true, MustFixOnly: true, Owner: "payments", Environment: "prod"},
			filtered("score >= ? AND safety_class = 'safe' AND must_fix_class = 'must_fix' AND if(match(owner_team, ?), splitByChar('@', owner_team)[1], owner_team) IN (?) AND environment = ?",
				uint8(1), asset.OwnerEmailPattern, "payments", "prod"), true},
		"filtered small page": {Filter{SortByScore: true, MustFixOnly: true, Limit: 25, Cursor: cursor},
			rankedPlan{limit: 25, candidates: rankedPageCandidates, match: "must_fix_class = 'must_fix'", exhaustible: true}, true},
		"newest-first declines":          {Filter{Limit: 25}, rankedPlan{}, false},
		"must fix newest-first declines": {Filter{MustFixOnly: true}, rankedPlan{}, false},
		"must fix by source declines":    {Filter{SortByScore: true, MustFixOnly: true, Source: "aws"}, rankedPlan{}, false},
		"must fix by severity declines":  {Filter{SortByScore: true, MustFixOnly: true, Severity: SeverityHigh}, rankedPlan{}, false},
		"must fix with resolved":         {Filter{SortByScore: true, MustFixOnly: true, IncludeResolved: true}, rankedPlan{}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			plan, ok := rankedPagePlan(tc.f)
			require.Equal(t, tc.ok, ok)
			require.Equal(t, tc.plan, plan)
			if ok {
				require.GreaterOrEqual(t, plan.candidates, plan.limit, "a sample smaller than the page can never fill it")
				// The full query must select the same page size.
				_, args, err := listKeysQuery(tc.f)
				require.NoError(t, err)
				require.Equal(t, plan.limit, args[len(args)-1])
			}
		})
	}
}

// The shortcut may only take filters it can evaluate on the enrichment row
// that carries the score. A filter on the findings table, or a different
// order, must keep declining; a new Filter field must be classified here.
func TestRankedPagePlanClassifiesEveryFilter(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cases := map[string]struct {
		value  any
		ranked bool
	}{
		"Source": {"source", false}, "Severity": {SeverityHigh, false},
		"ResourceID": {"resource", false}, "ResourceIDs": {[]string{"resource"}, false}, "CheckID": {"check", false},
		"MinScore": {uint8(1), true}, "SortByScore": {false, false},
		"SafeOnly": {true, true}, "MustFixOnly": {true, true}, "MustFixClass": {"elevated", true}, "Unenriched": {true, false},
		"Owner": {"team", true}, "OwnerIn": {[]string{"team"}, true}, "Environment": {"prod", true}, "StaleFirst": {true, false},
		"EnrichedBefore": {now, false}, "OldestFirst": {true, false}, "IncludeResolved": {true, false}, "NewestFirstSeen": {true, true},
		"DetectedAfter": {now, false}, "DetectedBefore": {now, false},
		"Limit": {25, true}, "Cursor": {EncodeCursor(Finding{ID: "id", Score: 40}, true), true},
		"CVEIn": {[]string{"CVE-2024-0001"}, false}, "ResourceAccountIn": {[]string{"111"}, false},
		"CheckIDIn": {[]string{"check"}, false}, "IDIn": {[]string{"f1"}, false}, "Category": {"audit", false},
		"Provider": {"gcp", false}, "Search": {"flow log", false},
		"LiveOnly": {true, false}, "ExcludedScopes": {[]ExcludedScope{{ConnectorID: "c", Region: "r"}}, true}, "WalkStart": {now, true},
	}
	require.Len(t, cases, reflect.TypeFor[Filter]().NumField(), "classify new filters before the shortcut serves them")
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := Filter{SortByScore: true}
			reflect.ValueOf(&f).Elem().FieldByName(name).Set(reflect.ValueOf(tc.value))
			_, ok := rankedPagePlan(f)
			require.Equal(t, tc.ranked, ok)
		})
	}
}

// The scan's row predicate and the full query's latest-row predicate must be
// the same test of the same column, or the two readers select different pages.
func TestRankedMatchMirrorsFullQuery(t *testing.T) {
	cases := map[string]struct {
		f    Filter
		full string // the full query's predicate over the latest row
	}{
		"score >= ?":                  {Filter{MinScore: 40}, "score >= ?"},
		"safety_class = 'safe'":       {Filter{SafeOnly: true}, "safety_class = 'safe'"},
		"must_fix_class = 'must_fix'": {Filter{MustFixOnly: true}, "must_fix_class = 'must_fix'"},
		"if(match(owner_team, ?), splitByChar('@', owner_team)[1], owner_team) IN (?)": {Filter{Owner: "payments"}, "if(match(argMax(owner_team, enriched_at), ?), splitByChar('@', argMax(owner_team, enriched_at))[1], argMax(owner_team, enriched_at)) IN (?)"},
		"owner_source = 'none'": {Filter{Owner: OwnerUnowned}, "argMax(owner_source, enriched_at) = 'none'"},
		"environment = ?":       {Filter{Environment: "prod"}, "argMax(environment, enriched_at) = ?"},
	}
	for match, tc := range cases {
		t.Run(match, func(t *testing.T) {
			tc.f.SortByScore = true
			got, args := rankedMatch(tc.f)
			require.Equal(t, match, got)
			require.Len(t, args, strings.Count(match, "?"))
			q, fullArgs, err := listKeysQuery(tc.f)
			require.NoError(t, err)
			require.Contains(t, q, tc.full)
			for _, arg := range args {
				require.Contains(t, fullArgs, arg)
			}
		})
	}
	match, args := rankedMatch(Filter{SortByScore: true, Limit: 25})
	require.Empty(t, match)
	require.Empty(t, args)
}

func TestRankedPageResult(t *testing.T) {
	unfiltered := rankedPlan{limit: 2, candidates: 128, match: rankedPositiveScore}
	filtered := rankedPlan{limit: 2, candidates: 128, match: "must_fix_class = 'must_fix'", exhaustible: true}
	cases := map[string]struct {
		plan               rankedPlan
		sampled, ambiguous int
		ids                []string
		want               []string
		complete           bool
	}{
		"full page":                            {unfiltered, 128, 0, []string{"c", "b"}, []string{"c", "b"}, true},
		"surplus candidates are cut":           {unfiltered, 128, 0, []string{"c", "b", "a"}, []string{"c", "b"}, true},
		"filtered full page":                   {filtered, 128, 0, []string{"c", "b", "a"}, []string{"c", "b"}, true},
		"filtered full page, exhausted scan":   {filtered, 3, 0, []string{"c", "b"}, []string{"c", "b"}, true},
		"unfiltered short page hides the tail": {unfiltered, 1, 0, []string{"c"}, nil, false},
		"unfiltered empty sample":              {unfiltered, 0, 0, nil, nil, false},
		"filtered short page, exhausted scan":  {filtered, 127, 0, []string{"c"}, []string{"c"}, true},
		"filtered empty, exhausted scan":       {filtered, 5, 0, nil, nil, true},
		"filtered nothing stored":              {filtered, 0, 0, nil, nil, true},
		"filtered short page, full scan":       {filtered, 128, 0, []string{"c"}, nil, false},
		"filtered empty, full scan":            {filtered, 128, 0, nil, nil, false},
		"ambiguous full page":                  {unfiltered, 128, 1, []string{"c", "b"}, nil, false},
		"ambiguous exhausted scan":             {filtered, 3, 1, []string{"c"}, nil, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, complete := rankedPageResult(tc.plan, tc.sampled, tc.ambiguous, tc.ids)
			require.Equal(t, tc.complete, complete)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestEffectiveLimit(t *testing.T) {
	for requested, want := range map[int]int{
		0: DefaultLimit, -1: DefaultLimit, 1: 1, 25: 25,
		DefaultLimit: DefaultLimit, DefaultLimit + 1: DefaultLimit,
	} {
		require.Equal(t, want, effectiveLimit(requested), "requested %d", requested)
	}
}

// An account-limited list keeps the findings whose latest resource is an
// asset of those accounts, checked after the collapse to the latest version,
// and keeps every other filter's placement.
func TestListKeysQueryLimitsToResourceAccounts(t *testing.T) {
	for _, f := range []Filter{
		{ResourceAccountIn: []string{"111", "222"}},
		{ResourceAccountIn: []string{"111", "222"}, ResourceID: "arn:x", Severity: SeverityHigh, MinScore: 1},
	} {
		q, args, err := listKeysQuery(f)
		require.NoError(t, err)
		groupByIdx := strings.Index(q, " GROUP BY f.id")
		require.Greater(t, groupByIdx, -1)
		cond := "argMax(f.resource_id, f.synced_at) IN (SELECT id FROM assets WHERE " + asset.InventoryReadCond +
			" AND id IN (SELECT id FROM assets WHERE account_id IN (?, ?))" +
			" GROUP BY id HAVING argMax(account_id, synced_at) IN (?, ?))"
		require.Contains(t, q[groupByIdx:], cond, "the account check reads the latest version's resource, "+
			"and each live asset's latest account, aggregating only ids ever in the accounts")
		require.NotContains(t, q[:groupByIdx], "account_id", "never a pre-aggregation filter")
		require.Equal(t, strings.Count(q, "?"), len(args), "every placeholder has its argument")
		var bound []any
		for _, a := range args {
			if a == "111" || a == "222" {
				bound = append(bound, a)
			}
		}
		require.Equal(t, []any{"111", "222", "111", "222"}, bound, "the accounts are bound for the pre-narrowing IN and the HAVING")
	}
	q, _, err := listKeysQuery(Filter{})
	require.NoError(t, err)
	require.NotContains(t, q, "account_id")
}

// TestListKeysQueryLiveOnly: the compliance drill-down lists what compliance
// counts. live_only drops IaC declarations and findings on verified-gone
// resources in SQL, scoped to the check, and is refused without a check.
func TestListKeysQueryLiveOnly(t *testing.T) {
	q, args, err := listKeysQuery(Filter{CheckID: "aws-ec2-public-ip", LiveOnly: true, SortByScore: true})
	require.NoError(t, err)
	require.Contains(t, q, "f.source != '"+SourceIaC+"'")
	require.Contains(t, q, liveResourceCond)
	require.Contains(t, q, asset.EphemeralLivenessCond)
	require.Equal(t, strings.Count(q, "?"), len(args), "every placeholder is bound")
	require.Contains(t, args, any("aws-ec2-public-ip"))

	// With excluded scopes the drill-down drops their resources too, as the
	// compliance counts do, every placeholder still bound.
	q, args, err = listKeysQuery(Filter{CheckID: "aws-ec2-public-ip", LiveOnly: true, SortByScore: true,
		ExcludedScopes: []ExcludedScope{{ConnectorID: "c1", Region: "ap-east-1"}}})
	require.NoError(t, err)
	require.Contains(t, q, "(asset_connector, asset_region) IN ((?, ?))")
	require.Equal(t, strings.Count(q, "?"), len(args), "every placeholder is bound")
	require.Contains(t, args, any("ap-east-1"))

	_, _, err = listKeysQuery(Filter{LiveOnly: true})
	require.ErrorIs(t, err, ErrLiveOnlyNeedsCheck)
	require.False(t, unfilteredScorePage(Filter{SortByScore: true, LiveOnly: true}))
}

// "Newest" (sort=detected) orders by first observation: detected_at is
// re-stamped by every sweep, so ordering by it listed the last sync's
// re-observations as the newest findings. The cursor carries the first-seen
// time and refuses a detected_at token.
func TestListKeysQuery_NewestSortsByFirstSeen(t *testing.T) {
	f, err := ParseListFilter(url.Values{"sort": {"detected"}})
	require.NoError(t, err)
	require.True(t, f.NewestFirstSeen)
	q, _, err := listKeysQuery(f)
	require.NoError(t, err)
	require.Contains(t, q, "ORDER BY first_detected_at DESC, id DESC")
	require.Contains(t, q, "minIf(f.first_detected_at, f.first_detected_at > toDateTime(0)) AS first_detected_at")

	first := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	page := make([]Finding, effectiveLimit(f.Limit))
	page[len(page)-1] = Finding{ID: "last", DetectedAt: first.Add(48 * time.Hour), FirstDetectedAt: first}
	f.Cursor = NextCursor(page, f)
	q, args, err := listKeysQuery(f)
	require.NoError(t, err)
	require.Contains(t, q, "(first_detected_at, id) < (?, ?)")
	require.Contains(t, args, any(first))

	f.Cursor = EncodeCursor(Finding{ID: "x", DetectedAt: first}, false)
	_, _, err = listKeysQuery(f)
	require.ErrorIs(t, err, ErrBadCursor)

	// Internal sweeps that page by detected_at keep their order.
	q, _, err = listKeysQuery(Filter{OldestFirst: true})
	require.NoError(t, err)
	require.Contains(t, q, "ORDER BY detected_at ASC")
}

// A link from a set that counts findings opens exactly those findings: ids
// is an exact id set, and live_only with one check is the evidence a
// compliance control counts (no IaC declaration), not a substring search
// that also matches other sources' findings of the same CVE.
func TestParseListFilter_ExactIDsAndLiveCheck(t *testing.T) {
	f, err := ParseListFilter(url.Values{"ids": {"a1, b2"}})
	require.NoError(t, err)
	require.Equal(t, []string{"a1", "b2"}, f.IDIn)
	q, args, err := listKeysQuery(f)
	require.NoError(t, err)
	require.Contains(t, q, "f.id IN (?, ?)")
	require.Equal(t, []any{"a1", "b2"}, args[:2])

	many := make([]string, MaxFindingIDs+1)
	for i := range many {
		many[i] = fmt.Sprintf("id%d", i)
	}
	_, err = ParseListFilter(url.Values{"ids": {strings.Join(many, ",")}})
	require.Error(t, err)

	f, err = ParseListFilter(url.Values{"checks": {"aws-sg-open"}, "live_only": {"true"}})
	require.NoError(t, err)
	require.True(t, f.LiveOnly)
	require.Equal(t, "aws-sg-open", f.CheckID)
	require.Empty(t, f.CheckIDIn)
	q, _, err = listKeysQuery(f)
	require.NoError(t, err)
	require.Contains(t, q, "f.source != '"+SourceIaC+"'")

	_, err = ParseListFilter(url.Values{"live_only": {"true"}})
	require.Error(t, err, "live evidence is defined per check")
	_, err = ParseListFilter(url.Values{"checks": {"a,b"}, "live_only": {"true"}})
	require.Error(t, err)
}

func TestListKeysQueryResourceIDsScopesCandidatesAndLatestVersion(t *testing.T) {
	f := Filter{ResourceIDs: []string{"resource-a", "resource-b"}, SortByScore: true}
	q, args, err := listKeysQuery(f)
	require.NoError(t, err)
	require.Contains(t, q, "f.resource_id IN (?, ?)")
	require.Contains(t, q, "argMax(f.resource_id IN (?, ?), f.synced_at)")
	require.Contains(t, q, "resource_id IN (?, ?)")
	require.Equal(t, 3, strings.Count(q, "resource_id IN (?, ?)"))
	require.Len(t, args, 7) // three bindings of both resource IDs, then LIMIT
	_, ok := rankedPagePlan(f)
	require.False(t, ok)
}
