package note

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func claimBody(relation, kind, id, value, extra string) string {
	return `{"subject_kind":"` + kind + `","subject_id":"` + id + `","relation":"` + relation +
		`","value":` + value + `,"expires_at":"` + validExpiry + `"` + extra + `}`
}

func TestAddHandler_ClaimCreated(t *testing.T) {
	h, repo, audit := newTestHandler()
	rec := doAdd(h, claimBody("deploys_from", "asset", "a-1", `{"repo":"acme/infra","path":"db"}`, `,"audience":["222","111"]`))

	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "deploys_from", got["relation"])
	require.Equal(t, map[string]any{"repo": "acme/infra", "path": "db"}, got["value"])
	require.Equal(t, []any{"111", "222"}, got["audience"])
	require.Equal(t, "confirmed", got["status"])
	require.Equal(t, "admin@b.example", got["author"])
	require.Equal(t, validExpiry, got["verify_by"], "verify_by defaults to 90 days, capped at the expiry")
	require.Equal(t, "verify_first", got["use"], "an asset claim nobody has rechecked is not an answer")
	require.Nil(t, got["check"])
	require.Len(t, repo.rows, 1)
	require.Contains(t, audit.events[0].Details, `"relation":"deploys_from"`)
}

func TestAddHandler_AccountAndEstateClaims(t *testing.T) {
	h, _, _ := newTestHandler()
	rec := doAdd(h, claimBody("accountable_team", "account", "123456789012", `{"team":"payments"}`, `,"verify_by":"2026-10-15T00:00:00Z"`))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"use":"verify_first"`, "an account claim nobody has rechecked is not an answer")

	rec = doAdd(h, claimBody("runbook", "account", "123456789012", `{"url":"https://wiki.example.com/rb"}`, ``))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"use":"answer"`)

	rec = doAdd(h, claimBody("ground_rule", "estate", "estate", `{"text":"prod changes need two reviewers"}`, `,"audience":["*"]`))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
}

func TestAddHandler_ClaimErrors(t *testing.T) {
	cases := []struct {
		name   string
		body   string
		status int
		detail string
	}{
		{"bad relation", claimBody("owner", "asset", "a", `{}`, ``), http.StatusBadRequest, "relation must be"},
		{"bad value", claimBody("deploys_from", "asset", "a", `{"repo":"x"}`, ``), http.StatusBadRequest, "owner/name"},
		{"missing value", `{"subject_kind":"asset","subject_id":"a","relation":"runbook","expires_at":"` + validExpiry + `"}`, http.StatusBadRequest, "value is required"},
		{"bad audience", claimBody("runbook", "asset", "a", `{"url":"https://a.example.com"}`, `,"audience":["a b"]`), http.StatusBadRequest, "audience"},
		{"wrong subject", claimBody("deploys_from", "estate", "estate", `{"repo":"a/b"}`, ``), http.StatusBadRequest, "cannot attach"},
		{"verify_by after expiry", claimBody("runbook", "asset", "a", `{"url":"https://a.example.com"}`, `,"verify_by":"2027-06-01T00:00:00Z"`), http.StatusBadRequest, "verify_by"},
		{"note on an account", `{"subject_kind":"account","subject_id":"1","body":"x","expires_at":"` + validExpiry + `"}`, http.StatusBadRequest, "subject_kind"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, repo, _ := newTestHandler()
			rec := doAdd(h, tc.body)
			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			require.Contains(t, rec.Body.String(), tc.detail)
			require.Empty(t, repo.rows)
		})
	}
}

func TestAddHandler_ClaimOnAPIKey_403(t *testing.T) {
	h, repo, _ := newTestHandler()
	body := claimBody("runbook", "asset", "a", `{"url":"https://a.example.com"}`, ``)
	req := httptest.NewRequest(http.MethodPost, "/api/notes", strings.NewReader(body)).WithContext(keyCtx())
	rec := httptest.NewRecorder()
	h.Add(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Empty(t, repo.rows, "an agent cannot declare a claim")
}

func TestListHandler_ByRelation(t *testing.T) {
	h, _, _ := newTestHandler()
	require.Equal(t, http.StatusCreated, doAdd(h, claimBody("ground_rule", "estate", "estate", `{"text":"one"}`, `,"audience":["*"]`)).Code)
	require.Equal(t, http.StatusCreated, doAdd(h, claimBody("ground_rule", "asset", "a-1", `{"text":"two"}`, ``)).Code)
	require.Equal(t, http.StatusCreated, doAdd(h, claimBody("runbook", "estate", "estate", `{"url":"https://a.example.com"}`, ``)).Code)
	require.Equal(t, http.StatusCreated, doAdd(h, addBody("plain")).Code)

	list := func(query string) []map[string]any {
		rec := httptest.NewRecorder()
		h.List(rec, httptest.NewRequest(http.MethodGet, "/api/notes?"+query, nil))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got []map[string]any
		if strings.Contains(query, "relation=") {
			var page struct {
				Notes []map[string]any `json:"notes"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page))
			got = page.Notes
		} else {
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		}
		return got
	}
	require.Len(t, list("relation=ground_rule"), 2)
	estate := list("relation=ground_rule&subject_kind=estate")
	require.Len(t, estate, 1)
	require.Equal(t, "answer", estate[0]["use"])
	require.Len(t, list("relation=note"), 1)
	require.Len(t, list("subject_kind=asset&subject_id=a-1"), 1, "without a relation the list is the subject's plain notes")
	require.Equal(t, "plain", list("subject_kind=asset&subject_id=a-1")[0]["body"])

	rec := httptest.NewRecorder()
	h.List(rec, httptest.NewRequest(http.MethodGet, "/api/notes?relation=bogus", nil))
	require.Equal(t, http.StatusBadRequest, rec.Code)
	rec = httptest.NewRecorder()
	h.List(rec, httptest.NewRequest(http.MethodGet, "/api/notes?relation=note&subject_kind=bogus", nil))
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestListHandler_ClaimCarriesItsCheck(t *testing.T) {
	h, repo, _ := newTestHandler()
	require.Equal(t, http.StatusCreated, doAdd(h, claimBody("deploys_from", "asset", "a-1", `{"repo":"a/b"}`, ``)).Code)
	var id string
	for k := range repo.rows {
		id = k
	}
	repo.checks[id] = AnchorCheck{NoteID: id, State: CheckContradicted, Reason: "moved", CheckedAt: testNow, ChangedAt: testNow}

	rec := httptest.NewRecorder()
	h.List(rec, httptest.NewRequest(http.MethodGet, "/api/notes?relation=deploys_from", nil))
	var got struct {
		Notes []map[string]any `json:"notes"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "verify_first", got.Notes[0]["use"])
	check, _ := got.Notes[0]["check"].(map[string]any)
	require.Equal(t, "contradicted", check["state"])
	require.Equal(t, "moved", check["reason"])
}

func TestListHandler_PlainNoteShape(t *testing.T) {
	h, _, _ := newTestHandler()
	require.Equal(t, http.StatusCreated, doAdd(h, addBody("x")).Code)
	rec := httptest.NewRecorder()
	h.List(rec, httptest.NewRequest(http.MethodGet, "/api/notes?subject_kind=asset&subject_id=a-1", nil))
	var got []map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "note", got[0]["relation"])
	require.Equal(t, map[string]any{}, got[0]["value"])
	require.Equal(t, []any{}, got[0]["audience"])
	require.Nil(t, got[0]["verify_by"])
	require.NotContains(t, got[0], "use")
	require.NotContains(t, got[0], "check")
}
