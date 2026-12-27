package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/assetctx"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

var findingsT0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// memFindingRepo serves findings from memory with the filters, ordering and
// keyset paging the Findings page relies on. Only the methods the list and
// summary read use are implemented.
type memFindingRepo struct {
	finding.Repo
	rows     []finding.Finding
	accounts map[string]string // resource id -> account
	sum      finding.Summary
	sources  []string // source of each Summary call
	// rescored is what EnrichedSince answers; walkStarts records its calls.
	rescored   bool
	rescoreErr error
	walkStarts []time.Time
}

func (m *memFindingRepo) Summary(_ context.Context, f finding.Filter) (finding.Summary, error) {
	m.sources = append(m.sources, f.Source)
	return m.sum, nil
}

func (m *memFindingRepo) List(_ context.Context, f finding.Filter) ([]finding.Finding, error) {
	var rows []finding.Finding
	for _, r := range m.rows {
		switch {
		case f.Source != "" && r.Source != f.Source,
			f.Severity != "" && r.Severity != f.Severity,
			f.ResourceID != "" && r.ResourceID != f.ResourceID,
			f.CheckID != "" && r.CheckID != f.CheckID,
			f.Owner != "" && r.OwnerTeam != f.Owner,
			f.Environment != "" && r.Environment != f.Environment,
			r.Score < f.MinScore,
			f.MustFixOnly && r.MustFixClass != "must_fix",
			f.MustFixClass != "" && r.MustFixClass != f.MustFixClass,
			f.SafeOnly && r.SafetyClass != "safe",
			!f.IncludeResolved && !r.ResolvedAt.IsZero(),
			len(f.ResourceAccountIn) > 0 && !contains(f.ResourceAccountIn, m.accounts[r.ResourceID]):
			continue
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if f.SortByScore && rows[i].Score != rows[j].Score {
			return rows[i].Score > rows[j].Score
		}
		if f.NewestFirstSeen && !f.SortByScore && !rows[i].FirstDetectedAt.Equal(rows[j].FirstDetectedAt) {
			return rows[i].FirstDetectedAt.After(rows[j].FirstDetectedAt)
		}
		if !f.NewestFirstSeen && !f.SortByScore && !rows[i].DetectedAt.Equal(rows[j].DetectedAt) {
			return rows[i].DetectedAt.After(rows[j].DetectedAt)
		}
		return rows[i].ID < rows[j].ID
	})
	if f.Cursor != "" {
		raw, err := base64.RawURLEncoding.DecodeString(f.Cursor)
		parts := strings.SplitN(string(raw), "|", 3)
		if len(parts) == 3 && parts[0] == "t" {
			// A score cursor with its walk start before the id.
			_, id, _ := strings.Cut(parts[2], "|")
			parts[0], parts[2] = "s", id
		}
		wantMode := "d"
		switch {
		case f.SortByScore:
			wantMode = "s"
		case f.NewestFirstSeen:
			wantMode = "f"
		}
		if err != nil || len(parts) != 3 || parts[0] != wantMode {
			return nil, finding.ErrBadCursor
		}
		for i, r := range rows {
			if r.ID == parts[2] {
				rows = rows[i+1:]
				break
			}
		}
	}
	limit := f.Limit
	if limit <= 0 || limit > finding.DefaultLimit {
		limit = finding.DefaultLimit
	}
	if len(rows) > limit {
		rows = rows[:limit]
	}
	return rows, nil
}

func (m *memFindingRepo) EnrichedSince(_ context.Context, t time.Time) (bool, error) {
	m.walkStarts = append(m.walkStarts, t)
	return m.rescored, m.rescoreErr
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func testFindings() *memFindingRepo {
	row := func(id, source string, sev finding.Severity, score uint8, res, check, owner, env string, age int) finding.Finding {
		return finding.Finding{
			ID: id, Source: source, Severity: sev, Score: score, ResourceID: res, CheckID: check,
			OwnerTeam: owner, Environment: env, DetectedAt: findingsT0.Add(time.Duration(age) * time.Hour),
			FirstDetectedAt: findingsT0.Add(time.Duration(age) * time.Hour),
		}
	}
	f1 := row("f1", "cspm", finding.SeverityHigh, 90, "r1", "c1", "payments", "prod", 1)
	f1.MustFixClass = "must_fix"
	f2 := row("f2", "cspm", finding.SeverityMedium, 70, "r2", "c2", "infra", "dev", 2)
	f2.SafetyClass = "safe"
	f2.MustFixClass = "elevated"
	f3 := row("f3", "supply_chain", finding.SeverityCritical, 70, "r1", "c3", "payments", "prod", 3)
	f4 := row("f4", "cspm", finding.SeverityLow, 10, "r3", "c1", "", "staging", 4)
	f5 := row("f5", "cspm", finding.SeverityHigh, 50, "r2", "c1", "payments", "prod", 5)
	f5.ResolvedAt = findingsT0.Add(6 * time.Hour)
	return &memFindingRepo{
		rows:     []finding.Finding{f1, f2, f3, f4, f5},
		accounts: map[string]string{"r1": "111", "r2": "222", "r3": "111"},
		sum: finding.Summary{
			Total: 7, BySeverity: map[finding.Severity]int{finding.SeverityHigh: 4, finding.SeverityLow: 3},
			ByBand: map[string]int{"page": 3, "monitor": 2}, Unenriched: 2,
			ByOwner: map[string]int{"payments": 5, "": 2}, ByEnvironment: map[string]int{"prod": 7},
			RuntimeAlerts: 1, ComputedAt: findingsT0,
		},
	}
}

func findingsHandler(repo finding.Repo) (*Handler, *finding.Service) {
	svc := finding.NewService(repo)
	h := NewHandler(fakeAssets{}, svc, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithFindingSummary(svc)
	return h, svc
}

type listedFindings struct {
	ids  []string
	next string
}

func callListFindings(t *testing.T, ctx context.Context, h *Handler, args map[string]any) listedFindings {
	t.Helper()
	out := fencedBody(t, rpcCtx(t, ctx, h, toolCall(t, "list_findings", args)))
	var got listedFindings
	for _, r := range out["findings"].([]any) {
		got.ids = append(got.ids, r.(map[string]any)["id"].(string))
	}
	require.EqualValues(t, len(got.ids), out["count"])
	got.next, _ = out["next_cursor"].(string)
	return got
}

func TestListFindings_Params(t *testing.T) {
	h, _ := findingsHandler(testFindings())
	for name, tc := range map[string]struct {
		args map[string]any
		want []string
	}{
		"default is score desc, resolved left out": {map[string]any{}, []string{"f1", "f2", "f3", "f4"}},
		"sort detected is newest first":            {map[string]any{"sort": "detected"}, []string{"f4", "f3", "f2", "f1"}},
		"sort score":                               {map[string]any{"sort": "score"}, []string{"f1", "f2", "f3", "f4"}},
		"source":                                   {map[string]any{"source": "supply_chain"}, []string{"f3"}},
		"severity any case":                        {map[string]any{"severity": "HIGH"}, []string{"f1"}},
		"resource_id":                              {map[string]any{"resource_id": "r1"}, []string{"f1", "f3"}},
		"check_id":                                 {map[string]any{"check_id": "c1"}, []string{"f1", "f4"}},
		"owner is normalised":                      {map[string]any{"owner": "@acme/Payments"}, []string{"f1", "f3"}},
		"environment":                              {map[string]any{"environment": "dev"}, []string{"f2"}},
		"min_score":                                {map[string]any{"min_score": 70}, []string{"f1", "f2", "f3"}},
		"min_score 0 and 100 are in bounds":        {map[string]any{"min_score": 0}, []string{"f1", "f2", "f3", "f4"}},
		"must_fix":                                 {map[string]any{"must_fix": true}, []string{"f1"}},
		"safe":                                     {map[string]any{"safe": true}, []string{"f2"}},
		"must_fix_class must_fix is the tab":       {map[string]any{"must_fix_class": "must_fix"}, []string{"f1"}},
		"must_fix_class elevated":                  {map[string]any{"must_fix_class": "elevated"}, []string{"f2"}},
		"must_fix with its own class":              {map[string]any{"must_fix": true, "must_fix_class": "must_fix"}, []string{"f1"}},
		"include_resolved":                         {map[string]any{"include_resolved": true}, []string{"f1", "f2", "f3", "f5", "f4"}},
		"filters combine":                          {map[string]any{"include_resolved": true, "check_id": "c1", "owner": "payments"}, []string{"f1", "f5"}},
		"limit":                                    {map[string]any{"limit": 2}, []string{"f1", "f2"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := callListFindings(t, viewerCtx(), h, tc.args)
			assert.Equal(t, tc.want, got.ids)
		})
	}
}

func TestListFindings_PassesTheFilterTheRESTHandlerBuilds(t *testing.T) {
	var got finding.Filter
	svc := recordingFindings{got: &got}
	h := NewHandler(fakeAssets{}, svc, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	rpc(t, h, toolCall(t, "list_findings", map[string]any{}))
	assert.True(t, got.SortByScore, "score desc is the default, as on GET /api/findings")
	assert.False(t, got.IncludeResolved)
	assert.Equal(t, defaultFindingsLimit, got.Limit, "the default page fits under the response cap")

	rpc(t, h, toolCall(t, "list_findings", map[string]any{
		"owner": "@acme/Payments", "min_score": 40, "must_fix": true, "safe": true, "limit": 5, "cursor": "c", "sort": "detected",
	}))
	assert.Equal(t, finding.Filter{
		Owner: "payments", MinScore: 40, MustFixOnly: true, SafeOnly: true, Limit: 5, Cursor: "c", NewestFirstSeen: true,
	}, got)
}

func TestListFindings_InvalidParams(t *testing.T) {
	h, _ := findingsHandler(testFindings())
	for name, args := range map[string]map[string]any{
		"severity unknown":                     {"severity": "bogus"},
		"severity empty":                       {"severity": ""},
		"severity number":                      {"severity": 3},
		"environment unknown":                  {"environment": "qa"},
		"min_score above 100":                  {"min_score": 101},
		"min_score negative":                   {"min_score": -1},
		"min_score string":                     {"min_score": "high"},
		"limit negative":                       {"limit": -1},
		"limit 0 is not the default":           {"limit": 0},
		"must_fix false is not 'not must-fix'": {"must_fix": false},
		"safe false is not 'not safe'":         {"safe": false},
		"live_only without check_id":           {"live_only": true},
		"limit over the maximum":               {"limit": maxFindingsLimit + 1},
		"limit string":                         {"limit": "5"},
		"limit fractional":                     {"limit": 2.5},
		"must_fix string":                      {"must_fix": "yes"},
		"must_fix_class unknown":               {"must_fix_class": "urgent"},
		"must_fix_class number":                {"must_fix_class": 1},
		"must_fix with another class":          {"must_fix": true, "must_fix_class": "routine"},
		"safe number":                          {"safe": 1},
		"include_resolved string":              {"include_resolved": "true"},
		"sort unknown":                         {"sort": "newest"},
		"sort number":                          {"sort": 1},
		"source number":                        {"source": 1},
		"resource_id list":                     {"resource_id": []string{"r1"}},
		"cursor malformed":                     {"cursor": "not-a-cursor"},
		"cursor from the other sort": {
			"sort": "detected", "cursor": finding.EncodeCursor(finding.Finding{ID: "f1", Score: 90}, true),
		},
	} {
		t.Run(name, func(t *testing.T) {
			resp := rpc(t, h, toolCall(t, "list_findings", args))
			require.NotNil(t, resp.Error)
			assert.Equal(t, codeInvalidParams, resp.Error.Code)
		})
	}
}

func TestListFindings_CursorRoundTrip(t *testing.T) {
	h, _ := findingsHandler(testFindings())
	for _, sortBy := range []string{"score", "detected"} {
		t.Run(sortBy, func(t *testing.T) {
			full := callListFindings(t, viewerCtx(), h, map[string]any{"sort": sortBy, "include_resolved": true})
			require.Len(t, full.ids, 5)
			require.Empty(t, full.next, "a short page is the last")

			var paged []string
			cursor := ""
			for pages := 0; ; pages++ {
				require.Less(t, pages, 10, "paging must end")
				args := map[string]any{"sort": sortBy, "include_resolved": true, "limit": 2}
				if cursor != "" {
					args["cursor"] = cursor
				}
				page := callListFindings(t, viewerCtx(), h, args)
				paged = append(paged, page.ids...)
				if page.next == "" {
					break
				}
				cursor = page.next
			}
			assert.Equal(t, full.ids, paged, "pages in order, no row twice or missed")
		})
	}
}

func TestListFindings_AccountScopedCallerSeesOnlyItsAccounts(t *testing.T) {
	h, _ := findingsHandler(testFindings())
	ctx := limitedCtx(auth.CredentialLimits{Accounts: []string{"111"}})
	got := callListFindings(t, ctx, h, map[string]any{"include_resolved": true})
	assert.Equal(t, []string{"f1", "f3", "f4"}, got.ids, "findings on r2 (account 222) are not returned")

	got = callListFindings(t, ctx, h, map[string]any{"resource_id": "r2", "include_resolved": true})
	assert.Empty(t, got.ids, "naming another account's resource finds nothing")

	paged := callListFindings(t, ctx, h, map[string]any{"limit": 1})
	assert.Equal(t, []string{"f1"}, paged.ids)
	next := callListFindings(t, ctx, h, map[string]any{"limit": 5, "cursor": paged.next})
	assert.Equal(t, []string{"f3", "f4"}, next.ids)
}

func TestGetFindingsSummary(t *testing.T) {
	repo := testFindings()
	h, _ := findingsHandler(repo)
	out := fencedBody(t, rpcCtx(t, viewerCtx(), h, toolCall(t, "get_findings_summary", map[string]any{"source": "cspm"})))
	assert.EqualValues(t, 7, out["total"])
	assert.EqualValues(t, 2, out["unenriched"])
	assert.EqualValues(t, 1, out["runtime_alerts"])
	assert.Equal(t, map[string]any{"page": float64(3), "monitor": float64(2)}, out["by_band"])
	assert.Equal(t, map[string]any{"high": float64(4), "low": float64(3)}, out["by_severity"])
	assert.Equal(t, []string{"cspm"}, repo.sources)

	resp := rpc(t, h, toolCall(t, "get_findings_summary", map[string]any{"source": 7}))
	require.NotNil(t, resp.Error)
	assert.Equal(t, codeInvalidParams, resp.Error.Code)
}

// The description names the key the no-class bucket is served under: an agent
// that looked up a key the response never carries would read "every finding
// is classified".
func TestGetFindingsSummary_DescriptionNamesTheNoClassKey(t *testing.T) {
	repo := testFindings()
	repo.sum.ByMustFixClass = map[string]int{"": 4}
	h, _ := findingsHandler(repo)
	out := fencedBody(t, rpcCtx(t, viewerCtx(), h, toolCall(t, "get_findings_summary", map[string]any{})))
	classes := out["by_must_fix_class"].(map[string]any)
	require.Len(t, classes, 1)
	desc := h.tools["get_findings_summary"].Description
	for key := range classes {
		assert.Contains(t, desc, fmt.Sprintf("the %q key is findings with no class", key))
	}
	assert.NotContains(t, desc, `the "" key`)
}

func TestSummaryTools_AreNotOfferedToAccountLimitedCredentials(t *testing.T) {
	h, _ := findingsHandler(testFindings())
	h.WithAssetSummary(&memAssetRepoSummary{})
	ctx := limitedCtx(auth.CredentialLimits{Accounts: []string{"111"}})
	for _, name := range []string{"get_findings_summary", "get_asset_summary"} {
		assert.NotContains(t, listedTools(t, ctx, h), name)
		resp := rpcCtx(t, ctx, h, toolCall(t, name, map[string]any{}))
		require.NotNil(t, resp.Error, name)
		assert.Equal(t, codeForbidden, resp.Error.Code, name)
		assert.Contains(t, listedTools(t, viewerCtx(), h), name)
	}
}

// restFindings calls GET /api/findings on the same service.
func restFindings(t *testing.T, svc *finding.Service, query string) (ids []string, next string, status int) {
	t.Helper()
	rec := httptest.NewRecorder()
	finding.NewHandler(svc, nil).List(rec, httptest.NewRequest(http.MethodGet, "/api/findings?"+query, nil))
	if rec.Code != http.StatusOK {
		return nil, "", rec.Code
	}
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
		NextCursor string `json:"next_cursor"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page))
	for _, it := range page.Items {
		ids = append(ids, it.ID)
	}
	return ids, page.NextCursor, rec.Code
}

// The MCP tool and the REST list return the same findings, in the same order,
// with the same next cursor, for the same filters.
func TestListFindings_MatchesRESTList(t *testing.T) {
	h, svc := findingsHandler(testFindings())
	for name, tc := range map[string]struct {
		query string
		args  map[string]any
	}{
		"no filters":       {"", map[string]any{}},
		"sort detected":    {"sort=detected", map[string]any{"sort": "detected"}},
		"source":           {"source=cspm", map[string]any{"source": "cspm"}},
		"severity":         {"severity=high", map[string]any{"severity": "high"}},
		"resource":         {"resource_id=r1", map[string]any{"resource_id": "r1"}},
		"check":            {"check_id=c1", map[string]any{"check_id": "c1"}},
		"owner":            {"owner=%40acme%2FPayments", map[string]any{"owner": "@acme/Payments"}},
		"environment":      {"environment=prod", map[string]any{"environment": "prod"}},
		"min_score":        {"min_score=70", map[string]any{"min_score": 70}},
		"must_fix":         {"must_fix=true", map[string]any{"must_fix": true}},
		"must_fix_class":   {"must_fix_class=elevated", map[string]any{"must_fix_class": "elevated"}},
		"safe":             {"safe=true", map[string]any{"safe": true}},
		"include_resolved": {"include_resolved=true", map[string]any{"include_resolved": true}},
		"category":         {"category=privesc", map[string]any{"category": "privesc"}},
		"provider":         {"provider=aws", map[string]any{"provider": "aws"}},
		"search":           {"q=c1", map[string]any{"q": "c1"}},
		"combined":         {"include_resolved=true&check_id=c1&owner=payments&sort=detected", map[string]any{"include_resolved": true, "check_id": "c1", "owner": "payments", "sort": "detected"}},
		"first page":       {"limit=2", map[string]any{"limit": 2}},
		"second page": {
			"limit=2&cursor=" + url.QueryEscape(finding.EncodeCursor(finding.Finding{ID: "f2", Score: 70}, true)),
			map[string]any{"limit": 2, "cursor": finding.EncodeCursor(finding.Finding{ID: "f2", Score: 70}, true)},
		},
	} {
		t.Run(name, func(t *testing.T) {
			wantIDs, wantNext, status := restFindings(t, svc, tc.query)
			require.Equal(t, http.StatusOK, status)
			got := callListFindings(t, viewerCtx(), h, tc.args)
			assert.Equal(t, wantIDs, got.ids)
			assert.Equal(t, cursorPosition(t, wantNext), cursorPosition(t, got.next))
		})
	}
}

// cursorPosition is a cursor without a score walk's start, which each read
// stamps with its own clock: the row it resumes after.
func cursorPosition(t *testing.T, cursor string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	require.NoError(t, err)
	parts := strings.SplitN(string(raw), "|", 4)
	if parts[0] == "t" {
		return "s|" + parts[1] + "|" + parts[3]
	}
	return string(raw)
}

// A score walk whose findings were re-scored after its first page says so on
// every later page, so a caller never takes the pages for the whole set; the
// first page, and a walk in first-seen order, are not checked.
func TestListFindings_FlagsAScoreWalkThatMoved(t *testing.T) {
	repo := testFindings()
	h, _ := findingsHandler(repo)
	call := func(args map[string]any) map[string]any {
		return fencedBody(t, rpcCtx(t, viewerCtx(), h, toolCall(t, "list_findings", args)))
	}
	first := call(map[string]any{"limit": 2})
	assert.NotContains(t, first, "score_order_moved")
	require.Empty(t, repo.walkStarts, "a first page has no walk to check")

	cursor := first["next_cursor"].(string)
	assert.NotContains(t, call(map[string]any{"limit": 2, "cursor": cursor}), "score_order_moved", "nothing re-scored")
	require.Len(t, repo.walkStarts, 1)
	assert.WithinDuration(t, time.Now(), repo.walkStarts[0], 15*time.Minute, "the check reads back from the walk's first page")

	repo.rescored = true
	moved := call(map[string]any{"limit": 2, "cursor": cursor})
	assert.Equal(t, true, moved["score_order_moved"])
	assert.Contains(t, moved["how_to_enumerate"], "sort=detected")

	repo.rescored, repo.rescoreErr = false, errors.New("ch down")
	failed := call(map[string]any{"limit": 2, "cursor": cursor})
	assert.Equal(t, true, failed["score_order_moved"], "a failed check is not an order that held, and the page is still served")
	assert.Contains(t, failed["how_to_enumerate"], "sort=detected")
	repo.rescoreErr = nil

	legacy := finding.EncodeCursor(finding.Finding{ID: "f2", Score: 70}, true)
	repo.rescored = false
	assert.Equal(t, true, call(map[string]any{"limit": 2, "cursor": legacy})["score_order_moved"],
		"a cursor without its walk start cannot show the order held")

	detected := call(map[string]any{"limit": 2, "sort": "detected"})
	repo.rescored = true
	assert.NotContains(t, call(map[string]any{"limit": 2, "sort": "detected", "cursor": detected["next_cursor"]}), "score_order_moved")
}

// What the REST list refuses with 400, the tool refuses as invalid params.
func TestListFindings_RefusesWhatRESTRefuses(t *testing.T) {
	h, svc := findingsHandler(testFindings())
	for name, tc := range map[string]struct {
		query string
		args  map[string]any
	}{
		"severity":    {"severity=bogus", map[string]any{"severity": "bogus"}},
		"environment": {"environment=qa", map[string]any{"environment": "qa"}},
		"min_score":   {"min_score=101", map[string]any{"min_score": 101}},
		"limit":       {"limit=-1", map[string]any{"limit": -1}},
		"cursor":      {"cursor=junk", map[string]any{"cursor": "junk"}},
		"category":    {"category=bogus", map[string]any{"category": "bogus"}},
		"provider":    {"provider=nosuch", map[string]any{"provider": "nosuch"}},
		"search":      {"q=x", map[string]any{"q": "x"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, status := restFindings(t, svc, tc.query)
			require.Equal(t, http.StatusBadRequest, status)
			resp := rpc(t, h, toolCall(t, "list_findings", tc.args))
			require.NotNil(t, resp.Error)
			assert.Equal(t, codeInvalidParams, resp.Error.Code)
		})
	}
}

func TestGetFindingsSummary_MatchesREST(t *testing.T) {
	h, svc := findingsHandler(testFindings())
	rec := httptest.NewRecorder()
	finding.NewHandler(svc, nil).Summary(rec, httptest.NewRequest(http.MethodGet, "/api/findings/summary", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var rest map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rest))
	assert.Equal(t, rest, fencedBody(t, rpcCtx(t, viewerCtx(), h, toolCall(t, "get_findings_summary", map[string]any{}))))
}

// realisticFindings is a repo of n findings sized like a real estate's: long
// titles, ARNs, advisory descriptions, remediation text and scanner metadata.
func realisticFindings(n int) *memFindingRepo {
	repo := &memFindingRepo{accounts: map[string]string{}}
	for i := range n {
		id := fmt.Sprintf("%064x", i)
		repo.rows = append(repo.rows, finding.Finding{
			ID: id, Source: "supply_chain", Type: "vulnerability", Severity: finding.SeverityHigh,
			Title:        fmt.Sprintf("CVE-2026-%05d in libexample-%d: heap overflow in the request parser allows remote code execution", i, i),
			Description:  strings.Repeat("A crafted request makes the parser write past the end of its buffer. ", 12),
			ResourceType: "package", ResourceID: fmt.Sprintf("pkg:deb/debian/libexample-%d@1.2.3-4+deb12u%d?arch=amd64", i, i),
			ResourceName: fmt.Sprintf("libexample-%d", i), Region: "eu-west-1", CheckID: fmt.Sprintf("CVE-2026-%05d", i),
			Remediation: strings.Repeat("Upgrade libexample to 1.2.4 or later and rebuild the images that ship it. ", 6),
			Metadata:    map[string]string{"references": strings.Repeat("https://security-tracker.example/CVE ", 10), "fixed_version": "1.2.4"},
			DetectedAt:  findingsT0, FirstDetectedAt: findingsT0, EnrichedAt: findingsT0,
			Score: uint8(90 - i%50), ScoreBand: "high", SafetyClass: "caution", FixTarget: "repo:acme/platform-images",
			MustFixClass: "elevated", MustFixReason: "internet-reachable (2 hops) · blast 42",
			OwnerTeam: "platform", OwnerSource: "codeowners", OwnerConfidence: "high", Environment: "prod",
			LastRecordedAt: findingsT0,
		})
	}
	return repo
}

// The default page, and the largest page limit allows, fit under the response
// cap whole; the full rows the tool leaves out would not.
func TestListFindings_DefaultPageFitsTheCap(t *testing.T) {
	repo := realisticFindings(300)
	h, _ := findingsHandler(repo)
	for name, tc := range map[string]struct {
		args map[string]any
		want int
	}{
		"default":       {map[string]any{}, defaultFindingsLimit},
		"maximum limit": {map[string]any{"limit": maxFindingsLimit}, maxFindingsLimit},
	} {
		t.Run(name, func(t *testing.T) {
			resp := rpcCtx(t, viewerCtx(), h, toolCall(t, "list_findings", tc.args))
			require.Len(t, resp.Result.(map[string]any)["content"].([]any), 1, "no truncation notice")
			out := fencedBody(t, resp)
			require.NotContains(t, out, truncatedKey)
			require.Len(t, out["findings"], tc.want)
			require.NotEmpty(t, out["next_cursor"], "a full page pages on")
			row := out["findings"].([]any)[0].(map[string]any)
			for _, long := range []string{"description", "remediation", "metadata"} {
				require.NotContains(t, row, long, "list rows leave the long text to get_finding_context")
			}
			require.Contains(t, row, "title")
			require.Contains(t, row, "suppression_known")
		})
	}

	full, err := json.Marshal(assetctx.Unmeasured(repo.rows[:finding.DefaultLimit]))
	require.NoError(t, err)
	require.Greater(t, len(full), maxResultBytes, "the fixture is sized like a real estate: the REST default page of full rows overflows")
}

// The Must fix tab's whole set is enumerable through the tool: paging with
// next_cursor reaches every must-fix finding, each exactly once.
func TestListFindings_EnumeratesTheMustFixSet(t *testing.T) {
	repo := &memFindingRepo{}
	for i := range 7 {
		repo.rows = append(repo.rows, finding.Finding{
			ID: fmt.Sprintf("m%d", i), Severity: finding.SeverityHigh, Score: uint8(90 - i), MustFixClass: "must_fix",
			DetectedAt: findingsT0,
		})
	}
	repo.rows = append(repo.rows, finding.Finding{ID: "other", Score: 99, MustFixClass: "routine", DetectedAt: findingsT0})
	h, _ := findingsHandler(repo)

	var seen []string
	args := map[string]any{"must_fix_class": "must_fix", "limit": 3}
	for page := 0; ; page++ {
		require.Less(t, page, 10, "paging must end")
		got := callListFindings(t, viewerCtx(), h, args)
		seen = append(seen, got.ids...)
		if got.next == "" {
			break
		}
		args["cursor"] = got.next
	}
	require.Equal(t, []string{"m0", "m1", "m2", "m3", "m4", "m5", "m6"}, seen)
}

// fixedClusters resolves one queue cluster key to ids.
type fixedClusters struct {
	key      string
	ids      []string
	complete bool
}

func (c fixedClusters) ClusterFindingIDs(_ context.Context, key string) ([]string, bool, error) {
	if key != c.key {
		return nil, false, nil
	}
	return c.ids, c.complete, nil
}

// list_findings takes a queue cluster by key, as GET /api/findings?cluster=
// does: exactly the cluster's findings, with cluster_complete, and an unknown
// key is invalid params rather than every finding.
func TestListFindings_ClusterIsTheQueueCardsSet(t *testing.T) {
	var got finding.Filter
	h := NewHandler(fakeAssets{}, recordingFindings{got: &got}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithQueueClusters(fixedClusters{key: "CVE-1|remediate", ids: []string{"f1", "f2"}})
	out := fencedBody(t, callTool(t, viewerCtx(), h, "list_findings", map[string]any{"cluster": "CVE-1|remediate"}))
	assert.Equal(t, []string{"f1", "f2"}, got.IDIn)
	assert.Equal(t, false, out["cluster_complete"])

	requireRPCError(t, callTool(t, viewerCtx(), h, "list_findings", map[string]any{"cluster": "gone|remediate"}), codeInvalidParams)
	requireRPCError(t, callTool(t, viewerCtx(), h, "list_findings", map[string]any{"cluster": "CVE-1|remediate", "ids": "f1"}), codeInvalidParams)
	bare := NewHandler(fakeAssets{}, recordingFindings{got: &got}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	requireRPCError(t, callTool(t, viewerCtx(), bare, "list_findings", map[string]any{"cluster": "CVE-1|remediate"}), codeInvalidParams)

	// The queue spans every account: a credential limited to some is refused
	// before the queue is read.
	got = finding.Filter{}
	scoped := limitedCtx(auth.CredentialLimits{Accounts: []string{"111"}})
	resp := callTool(t, scoped, h, "list_findings", map[string]any{"cluster": "CVE-1|remediate"})
	requireRPCError(t, resp, codeInvalidParams)
	assert.Contains(t, resp.Error.Message, "limited to some accounts")
	assert.Empty(t, got.IDIn, "no finding was read")
}
