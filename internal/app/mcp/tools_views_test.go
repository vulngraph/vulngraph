package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/belief"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/policy"
	"github.com/vulngraph/vulngraph/internal/app/savedquery"
)

// ── list_finding_clusters ────────────────────────────────────────────────────

type fakeClusters struct {
	clusters  []finding.Cluster
	total     int
	err       error
	gotSource *string
	gotPage   *finding.ClusterPage
	gotFilter *finding.Filter
	log       *reads
}

func (f fakeClusters) Clusters(_ context.Context, flt finding.Filter, page finding.ClusterPage) ([]finding.Cluster, int, error) {
	f.log.add("Clusters")
	*f.gotSource = flt.Source
	if f.gotFilter != nil {
		*f.gotFilter = flt
	}
	if f.gotPage != nil {
		*f.gotPage = page
	}
	return f.clusters, f.total, f.err
}

func sampleClusters() []finding.Cluster {
	return []finding.Cluster{
		{CheckID: "s3-public", Title: "Public bucket", Severity: finding.Severity("high"), Source: "cspm", Remediation: "block public access", MaxScore: 90, WorstBand: "critical", Instances: 12, Resources: 9, KnownExploited: true, LastDetected: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)},
		{CheckID: "no-mfa", Title: "No MFA", Severity: finding.Severity("medium"), Source: "cspm", MaxScore: 40, Instances: 3, Resources: 3},
	}
}

func TestListFindingClusters_MatchesRESTAndPassesTheSourceFilter(t *testing.T) {
	var source string
	f := fakeClusters{clusters: sampleClusters(), total: 40, gotSource: &source, log: &reads{}}
	h := newHandler().WithFindingClusters(f)

	got := fencedBody(t, callTool(t, viewerCtx(), h, "list_finding_clusters", map[string]any{"source": "cspm"}))
	want := asMap(t, finding.NewClustersResponse(f.clusters, 40))
	want["total"], want["next_cursor"] = float64(40), "2"
	require.Equal(t, want, got, "the REST shape in the list envelope")
	require.Equal(t, "cspm", source)
	require.Equal(t, true, got["truncated"], "40 checks exist and 2 are listed")
	require.EqualValues(t, 40, got["total_checks"])
	require.Equal(t, []string{"Clusters"}, f.log.got())

	got = fencedBody(t, callTool(t, viewerCtx(), h, "list_finding_clusters", nil))
	require.Equal(t, "", source)
	require.Len(t, got["items"], 2)
}

// The grouped Findings view narrows clusters by search, provider, type and
// check set on the server; the tool takes the same filters, through the REST
// endpoint's parser, so an agent can reproduce "1 issue matching brotli".
func TestListFindingClusters_TakesTheGroupedViewsFilters(t *testing.T) {
	var source string
	var flt finding.Filter
	f := fakeClusters{clusters: sampleClusters(), total: 2, gotSource: &source, gotFilter: &flt, log: &reads{}}
	h := newHandler().WithFindingClusters(f)

	fencedBody(t, callTool(t, viewerCtx(), h, "list_finding_clusters", map[string]any{
		"q": " brotli ", "provider": "aws", "category": "vulnerability", "checks": []any{"c-1", "c-2"}, "limit": 5,
	}))
	want, _, err := finding.ParseClusterFilter(map[string][]string{
		"q": {" brotli "}, "provider": {"aws"}, "category": {"vulnerability"}, "checks": {"c-1,c-2"},
	})
	require.NoError(t, err)
	want.Limit = 5
	require.Equal(t, want, flt, "the REST endpoint's filter, read the same way")
	require.Equal(t, "brotli", flt.Search)
	require.Equal(t, []string{"c-1", "c-2"}, flt.CheckIDIn)

	for name, args := range map[string]map[string]any{
		"short search":     {"q": "b"},
		"blank search":     {"q": "   "},
		"unknown provider": {"provider": "nosuch"},
		"unknown category": {"category": "bogus"},
		"empty check set":  {"checks": []any{}},
		"checks not list":  {"checks": "c-1"},
	} {
		t.Run(name, func(t *testing.T) {
			requireRPCError(t, callTool(t, viewerCtx(), h, "list_finding_clusters", args), codeInvalidParams)
		})
	}
}

// The clusters page: the cursor is the offset the next page starts at, the
// limit reaches the read, and the last page has no cursor.
func TestListFindingClusters_PagesByCursor(t *testing.T) {
	var source string
	var page finding.ClusterPage
	f := fakeClusters{clusters: sampleClusters(), total: 4, gotSource: &source, gotPage: &page, log: &reads{}}
	h := newHandler().WithFindingClusters(f)

	got := fencedBody(t, callTool(t, viewerCtx(), h, "list_finding_clusters", map[string]any{"limit": 2}))
	require.Equal(t, finding.ClusterPage{}, page)
	require.Equal(t, "2", got["next_cursor"])
	got = fencedBody(t, callTool(t, viewerCtx(), h, "list_finding_clusters", map[string]any{"limit": 2, "cursor": "2"}))
	require.Equal(t, finding.ClusterPage{Offset: 2}, page)
	require.NotContains(t, got, "next_cursor", "offset 2 and 2 clusters are all 4")
	require.Equal(t, false, got["truncated"])
	requireRPCError(t, callTool(t, viewerCtx(), h, "list_finding_clusters", map[string]any{"cursor": "x"}), codeInvalidParams)
}

// band reaches the read as the Findings page's band=monitor link sends it,
// and an unknown band is refused, never ignored.
func TestListFindingClusters_PassesTheBand(t *testing.T) {
	var source string
	var page finding.ClusterPage
	h := newHandler().WithFindingClusters(fakeClusters{clusters: sampleClusters(), total: 2, gotSource: &source, gotPage: &page, log: &reads{}})
	fencedBody(t, callTool(t, viewerCtx(), h, "list_finding_clusters", map[string]any{"band": "monitor"}))
	require.Equal(t, finding.ClusterPage{Band: "monitor"}, page)
	requireRPCError(t, callTool(t, viewerCtx(), h, "list_finding_clusters", map[string]any{"band": "low"}), codeInvalidParams)
}

// pagedClusters serves a page of 4 clusters by offset, as the repo does: the
// total rides on the rows, so a page past the end carries none.
type pagedClusters struct{}

func (pagedClusters) Clusters(_ context.Context, f finding.Filter, page finding.ClusterPage) ([]finding.Cluster, int, error) {
	all := append(sampleClusters(), sampleClusters()...)
	if page.Offset >= len(all) {
		return nil, 0, nil
	}
	end := min(len(all), page.Offset+max(f.Limit, 1))
	return all[page.Offset:end], len(all), nil
}

// A cursor past the last cluster gives an empty page that still says how
// many checks there are, never total_checks 0.
func TestListFindingClusters_PastTheEndKeepsTheTotal(t *testing.T) {
	h := newHandler().WithFindingClusters(pagedClusters{})
	got := fencedBody(t, callTool(t, viewerCtx(), h, "list_finding_clusters", map[string]any{"cursor": "9"}))
	require.Empty(t, got["items"])
	require.EqualValues(t, 4, got["total_checks"])
	require.EqualValues(t, 4, got["total"])
	require.Equal(t, false, got["truncated"])
}

func TestListFindingClusters_InvalidSourceNeverReachesTheReader(t *testing.T) {
	var source string
	f := fakeClusters{gotSource: &source, log: &reads{}}
	h := newHandler().WithFindingClusters(f)
	requireRPCError(t, callTool(t, viewerCtx(), h, "list_finding_clusters", map[string]any{"source": 7}), codeInvalidParams)
	require.Empty(t, f.log.got())
}

// A misspelt source is refused with the known ones, as list_findings refuses
// it: an empty list would read as "no clusters for this source".
func TestListFindingClusters_UnknownSourceIsRefused(t *testing.T) {
	var source string
	f := fakeClusters{gotSource: &source, log: &reads{}}
	h := newHandler().WithFindingClusters(f)
	resp := callTool(t, viewerCtx(), h, "list_finding_clusters", map[string]any{"source": "aws_gaurdduty"})
	requireRPCError(t, resp, codeInvalidParams)
	require.Contains(t, resp.Error.Message, "aws_guardduty", "the error names the known sources")
	require.Empty(t, f.log.got())
}

func TestListFindingClusters_FailureIsAnErrorNotAnEmptyList(t *testing.T) {
	var source string
	h := newHandler().WithFindingClusters(fakeClusters{err: errors.New("clickhouse down"), gotSource: &source, log: &reads{}})
	requireToolError(t, callTool(t, viewerCtx(), h, "list_finding_clusters", nil))
}

func TestListFindingClusters_RefusedToAccountLimitedCallers(t *testing.T) {
	var source string
	h := newHandler().WithFindingClusters(fakeClusters{gotSource: &source, log: &reads{}})
	requireRefusedWhenScoped(t, h, scopedViewer(), "list_finding_clusters", nil)
}

func TestListFindingClusters_LargeResultKeepsItsCountsUnderTheCap(t *testing.T) {
	clusters := make([]finding.Cluster, 500)
	for i := range clusters {
		clusters[i] = finding.Cluster{CheckID: fmt.Sprintf("check-%d", i), Title: strings.Repeat("t", 150), Remediation: strings.Repeat("r", 400), Severity: finding.Severity("high"), Source: "cspm", Instances: 2, Resources: 2}
	}
	var source string
	h := newHandler().WithFindingClusters(fakeClusters{clusters: clusters, total: 900, gotSource: &source, log: &reads{}})

	for _, args := range []map[string]any{nil, {"limit": 500}} {
		resp := callTool(t, viewerCtx(), h, "list_finding_clusters", args)
		if args == nil {
			require.Len(t, resp.Result.(map[string]any)["content"], 1, "no truncation notice")
		}
		text := resultText(t, resp)
		require.Less(t, strings.Index(text, "total_checks"), strings.Index(text, "items"), "counts come first")
	}
	got := fencedBody(t, callTool(t, viewerCtx(), h, "list_finding_clusters", nil))
	require.Len(t, got["items"], defaultRowLimit)
	require.EqualValues(t, 900, got["total_checks"])
	require.Equal(t, true, got["truncated"])
	got = fencedBody(t, callTool(t, viewerCtx(), h, "list_finding_clusters", map[string]any{"limit": 3}))
	require.Len(t, got["items"], 3)
}

func TestListFindingClusters_InvalidLimit(t *testing.T) {
	var source string
	f := fakeClusters{gotSource: &source, log: &reads{}}
	h := newHandler().WithFindingClusters(f)
	for _, limit := range []any{0, -1, maxRowLimit + 1, "ten"} {
		requireRPCError(t, callTool(t, viewerCtx(), h, "list_finding_clusters", map[string]any{"limit": limit}), codeInvalidParams)
	}
	require.Empty(t, f.log.got())
}

// ── get_finding_belief ───────────────────────────────────────────────────────

type fakeBeliefs struct {
	b     belief.Belief
	err   error
	gotID *string
	log   *reads
	state string
}

func (f fakeBeliefs) Current(_ context.Context, id string) (belief.Current, error) {
	f.log.add("Get")
	*f.gotID = id
	return belief.Current{Belief: f.b, FindingState: f.state}, f.err
}

func sampleBelief() belief.Belief {
	return belief.Belief{
		FindingID: "f1", ResourceID: "arn:aws:s3:::b", Claim: "reachable and sensitive", Severity: finding.Severity("high"),
		Confidence: "medium", Status: "confirmed", Provenance: belief.ProvenanceAdjudicator,
		Evidence: []belief.Evidence{{Source: "graph", Fact: "bucket holds PII"}},
	}
}

func TestGetFindingBelief_MatchesRESTShape(t *testing.T) {
	var id string
	f := fakeBeliefs{b: sampleBelief(), gotID: &id, log: &reads{}}
	h := newHandler().WithBeliefs(f)

	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_finding_belief", map[string]any{"finding_id": "f1"}))
	require.Equal(t, asMap(t, belief.NewResponse(belief.Current{Belief: f.b})), got)
	require.Equal(t, "f1", id)
	require.Equal(t, "adjudicator", got["provenance"])
	require.Contains(t, got, "evidence")
	require.Equal(t, "unknown", got["finding_state"], "an unread finding is never read as open")
}

// A belief on a finding resolved since reads superseded, not a current claim.
func TestGetFindingBelief_ResolvedFindingIsSuperseded(t *testing.T) {
	var id string
	h := newHandler().WithBeliefs(fakeBeliefs{b: sampleBelief(), gotID: &id, log: &reads{}, state: belief.FindingResolved})
	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_finding_belief", map[string]any{"finding_id": "f1"}))
	require.Equal(t, "resolved", got["finding_state"])
	require.Equal(t, true, got["superseded"])
}

func TestGetFindingBelief_InvalidArguments(t *testing.T) {
	var id string
	f := fakeBeliefs{gotID: &id, log: &reads{}}
	h := newHandler().WithBeliefs(f)
	for name, args := range map[string]map[string]any{
		"missing":    nil,
		"empty":      {"finding_id": ""},
		"wrong type": {"finding_id": 5},
	} {
		t.Run(name, func(t *testing.T) {
			requireRPCError(t, callTool(t, viewerCtx(), h, "get_finding_belief", args), codeInvalidParams)
		})
	}
	require.Empty(t, f.log.got(), "invalid params never reach the reader")
}

func TestGetFindingBelief_NoBeliefAndFailureAreErrors(t *testing.T) {
	var id string
	absent := newHandler().WithBeliefs(fakeBeliefs{err: belief.ErrNotFound, gotID: &id, log: &reads{}})
	requireRPCError(t, callTool(t, viewerCtx(), absent, "get_finding_belief", map[string]any{"finding_id": "f1"}), codeInvalidParams)

	broken := newHandler().WithBeliefs(fakeBeliefs{err: errors.New("clickhouse down"), gotID: &id, log: &reads{}})
	requireToolError(t, callTool(t, viewerCtx(), broken, "get_finding_belief", map[string]any{"finding_id": "f1"}))
}

func TestGetFindingBelief_RefusedToAccountLimitedCallers(t *testing.T) {
	var id string
	h := newHandler().WithBeliefs(fakeBeliefs{b: sampleBelief(), gotID: &id, log: &reads{}})
	requireRefusedWhenScoped(t, h, scopedViewer(), "get_finding_belief", map[string]any{"finding_id": "f1"})
}

// ── list_saved_queries ───────────────────────────────────────────────────────

type fakeSavedQueries struct {
	qs   []savedquery.SavedQuery
	runs []savedquery.Run
	err  error
	log  *reads
}

func (f fakeSavedQueries) ListRuns(_ context.Context, id string, limit int) ([]savedquery.Run, error) {
	f.log.add(fmt.Sprintf("ListRuns %s %d", id, limit))
	return f.runs, nil
}

func (f fakeSavedQueries) List(context.Context) ([]savedquery.SavedQuery, error) {
	f.log.add("List")
	return f.qs, f.err
}

func TestListSavedQueries_MatchesRESTAndCarriesTheCypher(t *testing.T) {
	ran := time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)
	qs := []savedquery.SavedQuery{
		{ID: "q1", Name: "Public buckets", Cypher: "MATCH (a:Asset) RETURN a LIMIT 5", Schedule: "0 2 * * *", Enabled: true, LastRunAt: &ran, LastResultCount: 4},
		{ID: "q2", Name: "Broken schedule", Cypher: "MATCH (a) RETURN a", Schedule: "0 2 * *"},
	}
	f := fakeSavedQueries{qs: qs, log: &reads{}}
	h := newHandler().WithSavedQueries(f)

	got := fencedBody(t, callTool(t, viewerCtx(), h, "list_saved_queries", nil))
	require.Equal(t, asMap(t, savedquery.NewListResponse(qs)), got)
	rows := got["queries"].([]any)
	require.Equal(t, "MATCH (a:Asset) RETURN a LIMIT 5", rows[0].(map[string]any)["cypher"])
	require.Contains(t, rows[1].(map[string]any)["schedule_error"], "invalid schedule", "a schedule that can never fire is visible")
}

func TestListSavedQueries_NoneIsAnEmptyListAndFailureIsAnError(t *testing.T) {
	h := newHandler().WithSavedQueries(fakeSavedQueries{log: &reads{}})
	got := fencedBody(t, callTool(t, viewerCtx(), h, "list_saved_queries", nil))
	require.Equal(t, []any{}, got["queries"])

	broken := newHandler().WithSavedQueries(fakeSavedQueries{err: errors.New("pg down"), log: &reads{}})
	requireToolError(t, callTool(t, viewerCtx(), broken, "list_saved_queries", nil))
}

func TestListSavedQueries_RefusedToAccountLimitedCallers(t *testing.T) {
	h := newHandler().WithSavedQueries(fakeSavedQueries{log: &reads{}})
	requireRefusedWhenScoped(t, h, scopedViewer(), "list_saved_queries", nil)
}

// ── get_policy ───────────────────────────────────────────────────────────────

type fakePolicy struct {
	p   policy.Policy
	err error
	log *reads
}

func (f fakePolicy) Get(context.Context) (policy.Policy, error) {
	f.log.add("Get")
	return f.p, f.err
}

func TestGetPolicy_MatchesRESTAndIsOpenToAnySignedInCaller(t *testing.T) {
	p := policy.Policy{
		ID: "default", SuggestThreshold: 70, ActionRules: map[string]policy.ActionMode{"observe": "auto"},
		UpdatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), UpdatedBy: "a@b.example",
	}
	h := newHandler().WithPolicy(fakePolicy{p: p, log: &reads{}})

	for name, ctx := range map[string]context.Context{"viewer": viewerCtx(), "admin": adminCtx()} {
		got := fencedBody(t, callTool(t, ctx, h, "get_policy", nil))
		require.Equal(t, asMap(t, policy.NewResponse(p)), got, name)
	}
}

func TestGetPolicy_FailureIsAnError(t *testing.T) {
	h := newHandler().WithPolicy(fakePolicy{err: policy.ErrNotFound, log: &reads{}})
	requireToolError(t, callTool(t, viewerCtx(), h, "get_policy", nil))
}

func TestGetPolicy_RefusedToAccountLimitedCallers(t *testing.T) {
	h := newHandler().WithPolicy(fakePolicy{log: &reads{}})
	requireRefusedWhenScoped(t, h, scopedViewer(), "get_policy", nil)
}
