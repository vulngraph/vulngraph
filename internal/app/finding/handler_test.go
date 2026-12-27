package finding

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// decodePage unmarshals the findings list envelope into raw items.
func decodePage(t *testing.T, body []byte) (items []map[string]any, nextCursor string) {
	t.Helper()
	var page struct {
		Items      []map[string]any `json:"items"`
		NextCursor string           `json:"next_cursor"`
	}
	require.NoError(t, json.Unmarshal(body, &page))
	return page.Items, page.NextCursor
}

func newTestHandler(stored []Finding) (*Handler, *fakeRepo) {
	repo := &fakeRepo{stored: stored}
	return NewHandler(NewService(repo), nil), repo
}

// A score page read from a cursor says when the score order may have moved
// under the walk: re-scored since it began, the check failed, or the cursor
// does not carry its start.
func TestListHandler_ScoreOrderMoved(t *testing.T) {
	start := time.Now().Add(-time.Minute)
	walk := url.QueryEscape(EncodeScoreCursor(Finding{ID: "f", Score: 50}, start))
	legacy := url.QueryEscape(EncodeCursor(Finding{ID: "f", Score: 50}, true))
	for name, tc := range map[string]struct {
		query string
		repo  rescoreRepo
		want  any
	}{
		"first page":        {"", rescoreRepo{moved: true}, nil},
		"nothing re-scored": {"cursor=" + walk, rescoreRepo{}, nil},
		"re-scored":         {"cursor=" + walk, rescoreRepo{moved: true}, true},
		"check failed":      {"cursor=" + walk, rescoreRepo{err: context.DeadlineExceeded}, true},
		"legacy cursor":     {"cursor=" + legacy, rescoreRepo{}, true},
	} {
		t.Run(name, func(t *testing.T) {
			repo := &listingRescoreRepo{rescoreRepo: tc.repo}
			rec := httptest.NewRecorder()
			NewHandler(NewService(repo), nil).List(rec, httptest.NewRequest(http.MethodGet, "/api/findings?"+tc.query, nil))
			require.Equal(t, http.StatusOK, rec.Code)
			var page map[string]any
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page))
			require.Equal(t, tc.want, page["score_order_moved"])
		})
	}
}

// listingRescoreRepo lists nothing and answers EnrichedSince as configured.
type listingRescoreRepo struct{ rescoreRepo }

func (*listingRescoreRepo) List(context.Context, Filter) ([]Finding, error) { return nil, nil }

// fakeSuppressions reports fixed active/expired sets (and optionally an error, to
// prove a lookup failure never fails the findings list).
type fakeSuppressions struct {
	set     map[string]struct{}
	expired map[string]struct{}
	err     error
}

func (f fakeSuppressions) SuppressionStates(context.Context) (active, expired map[string]struct{}, err error) {
	return f.set, f.expired, f.err
}

func TestListHandler_ReturnsFindings(t *testing.T) {
	h, _ := newTestHandler([]Finding{
		{ID: "1", Source: "cspm", Type: "exposure", Severity: SeverityMedium, Title: "x", DetectedAt: time.Now()},
	})

	req := httptest.NewRequest(http.MethodGet, "/api/findings", nil)
	rec := httptest.NewRecorder()
	h.List(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	got, _ := decodePage(t, rec.Body.Bytes())
	require.Len(t, got, 1)
	require.Equal(t, "medium", got[0]["severity"])
}

// A row whose dependents were not measured says so: an absent or 0
// dependents never reads as "nothing depends on it".
func TestListHandler_ServesDependentsKnown(t *testing.T) {
	h, _ := newTestHandler([]Finding{
		{ID: "unread", Source: "cspm", Severity: SeverityMedium, Title: "x", DetectedAt: time.Now(), ResourceType: "iam_role", SafetyClass: "risky"},
		{ID: "read", Source: "cspm", Severity: SeverityMedium, Title: "x", DetectedAt: time.Now(), ResourceType: "iam_role", DependentsRead: DependentsReadExact},
		{ID: "cut", Source: "cspm", Severity: SeverityMedium, Title: "x", DetectedAt: time.Now(), ResourceType: "iam_role", Dependents: 900, DependentsRead: DependentsReadFloor},
	})
	rec := httptest.NewRecorder()
	h.List(rec, httptest.NewRequest(http.MethodGet, "/api/findings", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	got, _ := decodePage(t, rec.Body.Bytes())
	require.Len(t, got, 3)
	byID := map[string]map[string]any{}
	for _, r := range got {
		byID[r["id"].(string)] = r
	}
	require.Equal(t, false, byID["unread"]["dependents_known"])
	require.NotContains(t, byID["unread"], "dependents", "an unmeasured count is never served as a number")
	require.Equal(t, true, byID["read"]["dependents_known"])
	require.EqualValues(t, 0, byID["read"]["dependents"], "a measured 0 is served, not dropped")
	require.Equal(t, true, byID["cut"]["dependents_lower_bound"], "a cut read is a floor, never exact")
}

// The stored observation stamp is refreshed at most daily while nothing
// changes, so it is served as last_recorded_at: last_observed_at read as a
// per-sync re-observation time it never was.
func TestListHandler_ServesLastRecordedAt(t *testing.T) {
	recorded := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	h, _ := newTestHandler([]Finding{
		{ID: "1", Source: "cspm", Type: "exposure", Severity: SeverityMedium, Title: "x", DetectedAt: time.Now(), LastRecordedAt: recorded},
	})
	rec := httptest.NewRecorder()
	h.List(rec, httptest.NewRequest(http.MethodGet, "/api/findings", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	got, _ := decodePage(t, rec.Body.Bytes())
	require.Len(t, got, 1)
	require.Equal(t, "2026-01-02T03:04:05Z", got[0]["last_recorded_at"])
	require.NotContains(t, got[0], "last_observed_at")
}

func TestListHandler_FlagsSuppressed(t *testing.T) {
	repo := &fakeRepo{stored: []Finding{
		{ID: "1", Source: "cspm", Severity: SeverityHigh, Title: "a", DetectedAt: time.Now()},
		{ID: "2", Source: "cspm", Severity: SeverityHigh, Title: "b", DetectedAt: time.Now()},
	}}
	h := NewHandler(NewService(repo), fakeSuppressions{
		set:     map[string]struct{}{"2": {}},
		expired: map[string]struct{}{"1": {}},
	})

	req := httptest.NewRequest(http.MethodGet, "/api/findings", nil)
	rec := httptest.NewRecorder()
	h.List(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	got, _ := decodePage(t, rec.Body.Bytes())
	require.Len(t, got, 2)
	byID := map[string]map[string]any{got[0]["id"].(string): got[0], got[1]["id"].(string): got[1]}
	require.Nil(t, byID["1"]["is_suppressed"], "a finding whose exception expired is not suppressed (omitempty)")
	require.Equal(t, true, byID["1"]["exception_expired"], "an expired exception is surfaced on the finding")
	require.Equal(t, true, byID["2"]["is_suppressed"])
	require.Nil(t, byID["2"]["exception_expired"])
	require.Equal(t, true, byID["1"]["suppression_known"])
	require.Equal(t, true, byID["2"]["suppression_known"])
}

func TestListHandler_SuppressionLookupFailure_StillReturnsFindings(t *testing.T) {
	repo := &fakeRepo{stored: []Finding{{ID: "1", Source: "cspm", Severity: SeverityHigh, Title: "a", DetectedAt: time.Now()}}}
	h := NewHandler(NewService(repo), fakeSuppressions{err: context.DeadlineExceeded})

	req := httptest.NewRequest(http.MethodGet, "/api/findings", nil)
	rec := httptest.NewRecorder()
	h.List(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "a suppression-store hiccup must not fail the findings list")
	got, _ := decodePage(t, rec.Body.Bytes())
	require.Len(t, got, 1)
	require.Equal(t, false, got[0]["suppression_known"],
		"an unread suppression standing is unknown, not 'active'")
}

func TestListHandler_PassesFilters(t *testing.T) {
	h, repo := newTestHandler(nil)

	req := httptest.NewRequest(http.MethodGet, "/api/findings?source=cspm&severity=high&limit=10&sort=detected&cursor=abc", nil)
	h.List(httptest.NewRecorder(), req)

	require.Equal(t, "cspm", repo.filter.Source)
	require.Equal(t, SeverityHigh, repo.filter.Severity)
	require.Equal(t, 10, repo.filter.Limit)
	require.Equal(t, "abc", repo.filter.Cursor)
}

func TestListHandler_Severity(t *testing.T) {
	for name, tc := range map[string]struct {
		query  string
		status int
		want   Severity
	}{
		"lowercase":      {"severity=high", http.StatusOK, SeverityHigh},
		"uppercase":      {"severity=CRITICAL", http.StatusOK, SeverityCritical},
		"absent":         {"", http.StatusOK, ""},
		"unknown":        {"severity=bogus", http.StatusBadRequest, ""},
		"unlisted level": {"severity=moderate", http.StatusBadRequest, ""},
	} {
		t.Run(name, func(t *testing.T) {
			h, repo := newTestHandler(nil)
			rec := httptest.NewRecorder()
			h.List(rec, httptest.NewRequest(http.MethodGet, "/api/findings?"+tc.query, nil))
			require.Equal(t, tc.status, rec.Code)
			require.Equal(t, tc.want, repo.filter.Severity)
		})
	}
}

func TestParseSeverity(t *testing.T) {
	for in, want := range map[string]Severity{
		"critical": SeverityCritical, "High": SeverityHigh, " MEDIUM ": SeverityMedium,
		"low": SeverityLow, "INFO": SeverityInfo, "": "", "bogus": "", "high,low": "",
	} {
		got, ok := ParseSeverity(in)
		require.Equal(t, want != "", ok, in)
		require.Equal(t, want, got, in)
	}
}

// A full page (len == DefaultLimit) carries a next_cursor to seek past it; a
// short page does not.
func TestListHandler_NextCursorOnFullPage(t *testing.T) {
	full := make([]Finding, DefaultLimit)
	for i := range full {
		full[i] = Finding{ID: strconv.Itoa(i), Source: "cspm", Severity: SeverityHigh, Score: uint8(i % 100), DetectedAt: time.Now()}
	}
	h, _ := newTestHandler(full)
	rec := httptest.NewRecorder()
	h.List(rec, httptest.NewRequest(http.MethodGet, "/api/findings", nil))
	items, next := decodePage(t, rec.Body.Bytes())
	require.Len(t, items, DefaultLimit)
	require.NotEmpty(t, next, "a full page yields a cursor")

	h2, _ := newTestHandler(full[:3])
	rec2 := httptest.NewRecorder()
	h2.List(rec2, httptest.NewRequest(http.MethodGet, "/api/findings", nil))
	_, next2 := decodePage(t, rec2.Body.Bytes())
	require.Empty(t, next2, "a short page has no cursor")
}

// The cursor decision uses the page size the repo selected with: an explicit
// limit is full at that limit, and one above the cap is full at DefaultLimit.
func TestListHandler_NextCursorUsesEffectiveLimit(t *testing.T) {
	rows := make([]Finding, DefaultLimit)
	for i := range rows {
		rows[i] = Finding{ID: strconv.Itoa(i), Source: "cspm", Severity: SeverityHigh, Score: 50, DetectedAt: time.Now()}
	}
	cases := map[string]struct {
		url    string
		stored []Finding
		more   bool
	}{
		"explicit limit, full page":  {"/api/findings?limit=2", rows[:2], true},
		"explicit limit, short page": {"/api/findings?limit=3", rows[:2], false},
		"limit above the cap, full":  {"/api/findings?limit=500", rows, true},
		"limit above the cap, short": {"/api/findings?limit=500", rows[:199], false},
		"no limit, short page":       {"/api/findings", rows[:128], false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h, _ := newTestHandler(tc.stored)
			rec := httptest.NewRecorder()
			h.List(rec, httptest.NewRequest(http.MethodGet, tc.url, nil))
			items, next := decodePage(t, rec.Body.Bytes())
			require.Len(t, items, len(tc.stored))
			require.Equal(t, tc.more, next != "")
		})
	}
}

func TestResolveHandler_ResolvesAndStashesReason(t *testing.T) {
	h, repo := newTestHandler([]Finding{
		{ID: "f1", Source: "aws_guardduty", Severity: SeverityHigh, Title: "x", DetectedAt: time.Now()},
	})

	req := httptest.NewRequest(http.MethodPost, "/api/findings/f1/resolve",
		strings.NewReader(`{"reason":"verified via live check: instance terminated"}`))
	req.SetPathValue("id", "f1")
	rec := httptest.NewRecorder()
	h.Resolve(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var resp struct {
		ID         string    `json:"id"`
		ResolvedAt time.Time `json:"resolved_at"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Equal(t, "f1", resp.ID)
	require.False(t, resp.ResolvedAt.IsZero())

	require.Len(t, repo.stored, 2, "original row plus the resolved rewrite")
	resolved := repo.stored[len(repo.stored)-1]
	require.True(t, resolved.Resolved())
	require.Equal(t, "verified via live check: instance terminated", resolved.Metadata["resolved_reason"])
}

func TestResolveHandler_MissingReason_400(t *testing.T) {
	h, _ := newTestHandler([]Finding{{ID: "f1", DetectedAt: time.Now()}})

	req := httptest.NewRequest(http.MethodPost, "/api/findings/f1/resolve", strings.NewReader(`{}`))
	req.SetPathValue("id", "f1")
	rec := httptest.NewRecorder()
	h.Resolve(rec, req)

	require.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestResolveHandler_UnknownID_404(t *testing.T) {
	h, _ := newTestHandler(nil)

	req := httptest.NewRequest(http.MethodPost, "/api/findings/ghost/resolve", strings.NewReader(`{"reason":"x"}`))
	req.SetPathValue("id", "ghost")
	rec := httptest.NewRecorder()
	h.Resolve(rec, req)

	require.Equal(t, http.StatusNotFound, rec.Code)
}

func TestListHandler_BadLimit_400(t *testing.T) {
	h, _ := newTestHandler(nil)

	req := httptest.NewRequest(http.MethodGet, "/api/findings?limit=-5", nil)
	rec := httptest.NewRecorder()
	h.List(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	req = httptest.NewRequest(http.MethodGet, "/api/findings?limit=abc", nil)
	rec = httptest.NewRecorder()
	h.List(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestSummaryHandler_ReportsUnenrichedServerSide(t *testing.T) {
	h, _ := newTestHandler([]Finding{
		{ID: "1", Severity: SeverityHigh, ScoreBand: "page"},
		{ID: "2", Severity: SeverityLow},
		{ID: "3", Severity: SeverityLow},
	})
	rec := httptest.NewRecorder()
	h.Summary(rec, httptest.NewRequest(http.MethodGet, "/api/findings/summary", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var got struct {
		Total      int            `json:"total"`
		ByBand     map[string]int `json:"by_band"`
		Unenriched *int           `json:"unenriched"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.NotNil(t, got.Unenriched, "unenriched must always be present")
	require.Equal(t, 2, *got.Unenriched)
	require.Equal(t, got.Total-got.ByBand["page"], *got.Unenriched)
}
