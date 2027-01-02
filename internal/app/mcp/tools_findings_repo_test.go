package mcp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/cypherlint"
)

type repoFindingsGraph struct {
	resources []string
	fail      bool
	truncated bool
	queries   *[]string
}

func (g repoFindingsGraph) RunCypher(_ context.Context, q string, _, _ int) (explore.Result, error) {
	if g.queries != nil {
		*g.queries = append(*g.queries, q)
	}
	if g.fail {
		return explore.Result{}, errors.New("graph unavailable")
	}
	var nodes []explore.Node
	switch {
	case strings.Contains(q, "MATCH (r:Repo) WHERE"):
		nodes = append(nodes, explore.Node{ID: "example/repo"})
	case strings.Contains(q, "DeploysToService"):
		for _, id := range g.resources {
			nodes = append(nodes, explore.Node{ID: id})
		}
	}
	n := len(nodes)
	return explore.Result{Nodes: nodes, ResultRows: &n, Truncated: g.truncated}, nil
}

type repoFindingsLister struct {
	rows  []finding.Finding
	calls *int
}

func (l repoFindingsLister) ScoreOrderMoved(context.Context, finding.Filter) (bool, error) {
	return false, nil
}

func (l repoFindingsLister) List(_ context.Context, f finding.Filter) ([]finding.Finding, error) {
	if l.calls != nil {
		*l.calls++
	}
	less := func(a, b finding.Finding) bool {
		if f.SortByScore && a.Score != b.Score {
			return a.Score > b.Score
		}
		if !f.SortByScore && !a.FirstDetectedAt.Equal(b.FirstDetectedAt) {
			return a.FirstDetectedAt.After(b.FirstDetectedAt)
		}
		return a.ID > b.ID
	}
	var after *finding.Finding
	if f.Cursor != "" {
		raw, err := base64.RawURLEncoding.DecodeString(f.Cursor)
		if err != nil {
			return nil, finding.ErrBadCursor
		}
		parts := strings.Split(string(raw), "|")
		for _, row := range l.rows {
			if row.ID == parts[len(parts)-1] {
				copy := row
				after = &copy
			}
		}
		if after == nil {
			return nil, finding.ErrBadCursor
		}
	}
	var rows []finding.Finding
	for _, row := range l.rows {
		if !contains(f.ResourceIDs, row.ResourceID) || (after != nil && !less(*after, row)) ||
			(f.MustFixOnly && row.MustFixClass != "must_fix") || (f.Severity != "" && row.Severity != f.Severity) ||
			(len(f.IDIn) > 0 && !contains(f.IDIn, row.ID)) {
			continue
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return less(rows[i], rows[j]) })
	if len(rows) > f.Limit {
		rows = rows[:f.Limit]
	}
	return rows, nil
}

func TestRepoFindingsUsesOneListCall(t *testing.T) {
	calls := 0
	l := repoFindingsLister{calls: &calls}
	h := repoFindingHandler(repoFindingsGraph{resources: []string{"a", "b"}})
	_, _, err := h.listRepoFindings(context.Background(), l, map[string]any{"repo": "example/repo"}, finding.Filter{Limit: 10})
	require.NoError(t, err)
	require.Equal(t, 1, calls)
}

func repoFindingHandler(graph GraphCypher) *Handler {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := repoFindingsLister{rows: []finding.Finding{
		{ID: "f-repo", ResourceID: "example/repo", Score: 80, FirstDetectedAt: t0.Add(time.Hour), Severity: finding.SeverityHigh, MustFixClass: "must_fix"},
		{ID: "f-asset", ResourceID: "resource-a", Score: 90, FirstDetectedAt: t0, Severity: finding.SeverityHigh, MustFixClass: "must_fix"},
		{ID: "f-other", ResourceID: "unrelated", Score: 100, FirstDetectedAt: t0.Add(2 * time.Hour)},
	}}
	return NewHandler(fakeAssets{}, l, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, graph, nil, &fakeSuppress{}, nil, nil, nil).WithLimits(unlimited{}, unlimited{})
}

func TestListFindingsRepoMatchesAndPages(t *testing.T) {
	var queries []string
	h := repoFindingHandler(repoFindingsGraph{resources: []string{"resource-a"}, queries: &queries})
	for _, mode := range []struct {
		sort string
		want []string
	}{
		{"score", []string{"f-asset", "f-repo"}}, {"detected", []string{"f-repo", "f-asset"}},
	} {
		args := map[string]any{"repo": "example/repo", "sort": mode.sort, "limit": 1, "must_fix": true, "severity": "high"}
		var got []string
		for range 4 {
			out := fencedBody(t, rpc(t, h, toolCall(t, "list_findings", args)))
			require.Equal(t, true, out["repo_complete"])
			require.Equal(t, false, out["repo_truncated"])
			for _, row := range out["findings"].([]any) {
				got = append(got, row.(map[string]any)["id"].(string))
			}
			cursor, _ := out["next_cursor"].(string)
			if cursor == "" {
				break
			}
			args["cursor"] = cursor
		}
		require.Equal(t, mode.want, got)
	}
	for _, q := range queries {
		result := cypherlint.Validate(q)
		require.True(t, result.OK, "%s: %+v", q, result.Errors)
	}
	filtered := callListFindings(t, viewerCtx(), h, map[string]any{"repo": "example/repo", "ids": "f-repo,f-other"})
	require.Equal(t, []string{"f-repo"}, filtered.ids, "ids are intersected with the repository scope")
}

func TestListFindingsRepoRefusalsAndUnknowns(t *testing.T) {
	h := repoFindingHandler(repoFindingsGraph{resources: []string{"resource-a"}})
	for _, args := range []map[string]any{
		{"repo": ""}, {"repo": "   "}, {"repo": "invalid"}, {"repo": " example/repo"},
		{"repo": "example/repo", "resource_id": "resource-a"},
	} {
		requireRPCError(t, rpc(t, h, toolCall(t, "list_findings", args)), codeInvalidParams)
	}
	scoped := limitedCtx(auth.CredentialLimits{Accounts: []string{"111"}})
	requireRPCError(t, rpcCtx(t, scoped, h, toolCall(t, "list_findings", map[string]any{"repo": "example/repo"})), codeInvalidParams)
	requireToolError(t, rpc(t, repoFindingHandler(repoFindingsGraph{fail: true}), toolCall(t, "list_findings", map[string]any{"repo": "example/repo"})))
	requireToolError(t, rpc(t, repoFindingHandler(nil), toolCall(t, "list_findings", map[string]any{"repo": "example/repo"})))
	out := fencedBody(t, rpc(t, repoFindingHandler(repoFindingsGraph{truncated: true}), toolCall(t, "list_findings", map[string]any{"repo": "example/repo"})))
	require.Equal(t, false, out["repo_complete"])
	require.Equal(t, true, out["repo_truncated"])
}

func TestListFindingsRepoAssetBudgetKeepsRepo(t *testing.T) {
	var resources []string
	for i := range repoFindingAssetLimit + 1 {
		resources = append(resources, fmt.Sprintf("asset-%03d", i))
	}
	h := repoFindingHandler(repoFindingsGraph{resources: resources})
	out := fencedBody(t, rpc(t, h, toolCall(t, "list_findings", map[string]any{"repo": "example/repo"})))
	require.Equal(t, false, out["repo_complete"])
	rows := out["findings"].([]any)
	require.Len(t, rows, 1)
	require.Equal(t, "f-repo", rows[0].(map[string]any)["id"])
}
