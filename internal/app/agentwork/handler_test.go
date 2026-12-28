package agentwork

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// listRepo serves ps for any filter, at most f.Limit of them, and records the
// filter it was asked for.
type listRepo struct {
	Repo
	ps    []Proposal
	items []WorkItem
	got   *ProposalFilter
	after **PageCursor
}

func (r listRepo) ListProposals(_ context.Context, f ProposalFilter) ([]Proposal, error) {
	if r.got != nil {
		*r.got = f
	}
	return r.ps[:min(len(r.ps), f.Limit)], nil
}

func (r listRepo) ListWorkItems(_ context.Context, _ []string, after *PageCursor, limit int) ([]WorkItem, error) {
	if r.after != nil {
		*r.after = after
	}
	return r.items[:min(len(r.items), limit)], nil
}

func getList(t *testing.T, h http.HandlerFunc, target string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil).WithContext(session("viewer"))
	rec := httptest.NewRecorder()
	h(rec, req)
	var out map[string]any
	if rec.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	}
	return rec.Code, out
}

func listProposals(t *testing.T, svc *Service) []map[string]any {
	t.Helper()
	code, out := getList(t, NewHandler(svc).ListProposals, "/api/agent/proposals")
	require.Equal(t, http.StatusOK, code)
	var items []map[string]any
	for _, it := range out["items"].([]any) {
		items = append(items, it.(map[string]any))
	}
	return items
}

func TestListProposals_CarriesDisplayNames(t *testing.T) {
	svc := NewService(listRepo{ps: []Proposal{s3Proposal("p1", "c1", "f1")}}, planner{}).WithDirectory(newDirectory())
	got := listProposals(t, svc)
	require.Len(t, got, 1)
	assert.Equal(t, "triage-bot", got[0]["agent_name"])
	assert.Equal(t, "prod-aws", got[0]["connector_name"])
	assert.Equal(t, "payments", got[0]["account_label"])
	assert.Equal(t, "123456789012", got[0]["account_id"])
	assert.Equal(t, "Public S3 bucket", got[0]["finding_title"])
	assert.Equal(t, "critical", got[0]["finding_severity"])
	assert.Equal(t, "acme-public-reports", got[0]["resource_name"])
	assert.Equal(t, true, got[0]["display_known"])
	assert.Equal(t, "key:k1", got[0]["agent"], "the raw credential stays on the wire")
}

// An unresolved name is left out of the response, never sent as "".
func TestListProposals_UnresolvedNamesAreAbsent(t *testing.T) {
	dir := newDirectory()
	dir.conns, dir.finds = nil, nil
	svc := NewService(listRepo{ps: []Proposal{s3Proposal("p1", "c1", "f1")}}, planner{}).WithDirectory(dir)
	got := listProposals(t, svc)
	for _, k := range []string{"connector_name", "account_id", "account_label", "finding_title", "finding_severity"} {
		assert.NotContains(t, got[0], k)
	}
	assert.Equal(t, false, got[0]["display_known"])
	assert.Equal(t, "triage-bot", got[0]["agent_name"])

	dir.agents = nil
	got = listProposals(t, svc)
	assert.NotContains(t, got[0], "agent_name", "the owner email is not a stand-in for the name")
}

// The list sends the reviews the repository read for each proposal, as
// GET /api/agent/proposals/{id} does.
func TestListProposals_CarriesReviews(t *testing.T) {
	p := s3Proposal("p1", "c1", "f1")
	p.Reviews = []Review{{Verdict: VerdictAgree, Notes: "looks right", Reviewer: "rv", ReviewerKind: "agent"}}
	got := listProposals(t, NewService(listRepo{ps: []Proposal{p, s3Proposal("p2", "c1", "f1")}}, planner{}))
	require.Len(t, got, 2)
	reviews := got[0]["reviews"].([]any)
	require.Len(t, reviews, 1)
	assert.Equal(t, "looks right", reviews[0].(map[string]any)["notes"])
	assert.Equal(t, []any{}, got[1]["reviews"])
}

func proposals(n int) []Proposal {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	out := make([]Proposal, n)
	for i := range out {
		out[i] = Proposal{ID: fmt.Sprintf("6f1c9e1a-1b2c-4d5e-8f90-%012d", i), Agent: "key:k1", CreatedAt: base.Add(-time.Duration(i) * time.Minute)}
	}
	return out
}

// A list cut at its limit says so and hands back the cursor after its last
// row; one that came up short says neither.
func TestListProposals_SaysTruncatedAndPages(t *testing.T) {
	var got ProposalFilter
	svc := NewService(listRepo{ps: proposals(3), got: &got}, planner{})
	h := NewHandler(svc).ListProposals

	code, out := getList(t, h, "/api/agent/proposals?limit=2")
	require.Equal(t, http.StatusOK, code)
	assert.Len(t, out["items"], 2)
	assert.Equal(t, true, out["truncated"])
	assert.Equal(t, 3, got.Limit, "the service reads one past the limit to know more exist")
	cursor, _ := out["next_cursor"].(string)
	after, err := DecodeCursor(cursor)
	require.NoError(t, err)
	assert.Equal(t, proposals(3)[1].ID, after.ID, "the cursor is the last row sent")

	code, out = getList(t, h, "/api/agent/proposals?limit=3&cursor="+cursor)
	require.Equal(t, http.StatusOK, code)
	assert.Len(t, out["items"], 3)
	assert.Equal(t, false, out["truncated"])
	assert.NotContains(t, out, "next_cursor")
	require.NotNil(t, got.After)
	assert.Equal(t, after.ID, got.After.ID, "the cursor reaches the repository")

	code, _ = getList(t, h, "/api/agent/proposals?cursor=not-a-cursor")
	assert.Equal(t, http.StatusBadRequest, code)
}

func TestListWork_SaysTruncatedAndPages(t *testing.T) {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	items := make([]WorkItem, 3)
	for i := range items {
		items[i] = WorkItem{ID: fmt.Sprintf("6f1c9e1a-1b2c-4d5e-8f90-%012d", i), Status: WorkOpen, CreatedAt: base.Add(-time.Duration(i) * time.Minute), ExpiresAt: base.Add(time.Hour)}
	}
	var after *PageCursor
	h := NewHandler(NewService(listRepo{items: items, after: &after}, planner{})).ListWork

	code, out := getList(t, h, "/api/agent/work-items?limit=1")
	require.Equal(t, http.StatusOK, code)
	assert.Len(t, out["items"], 1)
	assert.Equal(t, true, out["truncated"])
	cursor, _ := out["next_cursor"].(string)
	require.NotEmpty(t, cursor)

	code, out = getList(t, h, "/api/agent/work-items?limit=200&cursor="+cursor)
	require.Equal(t, http.StatusOK, code)
	assert.Len(t, out["items"], 3)
	assert.Equal(t, false, out["truncated"])
	require.NotNil(t, after)
	assert.Equal(t, items[0].ID, after.ID)
}

func TestDecodeCursor(t *testing.T) {
	c := PageCursor{CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 123456000, time.UTC), ID: someID}
	got, err := DecodeCursor(c.Encode())
	require.NoError(t, err)
	assert.True(t, got.CreatedAt.Equal(c.CreatedAt))
	assert.Equal(t, c.ID, got.ID)
	none, err := DecodeCursor("")
	require.NoError(t, err)
	assert.Nil(t, none)
	for _, bad := range []string{"%%%", PageCursor{CreatedAt: c.CreatedAt, ID: "not-a-uuid"}.Encode(), "bm8tc2VwYXJhdG9y"} {
		_, err := DecodeCursor(bad)
		assert.ErrorIs(t, err, ErrInvalid, bad)
	}
}
