package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/costdata"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/identity"
	"github.com/vulngraph/vulngraph/internal/app/llmusage"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// reads records which service methods a tool called, so a test can show a tool
// reached only the read methods its interface offers.
type reads struct {
	mu    sync.Mutex
	names []string
}

func (r *reads) add(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.names = append(r.names, name)
}

func (r *reads) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.names)
}

func requireRPCError(t *testing.T, resp rpcResponse, code int) {
	t.Helper()
	require.NotNil(t, resp.Error, "expected a JSON-RPC error")
	require.Equal(t, code, resp.Error.Code, resp.Error.Message)
}

// asMap round-trips v through JSON, the way a client reads it.
func asMap(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

// restBody serves a GET to one REST handler and decodes the JSON body.
func restBody(t *testing.T, fn http.HandlerFunc, target string) any {
	t.Helper()
	rec := httptest.NewRecorder()
	fn(rec, httptest.NewRequest(http.MethodGet, target, nil).WithContext(viewerCtx()))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

// scopedViewer is a read key limited to account 111, as RequireAuth builds it.
func scopedViewer() context.Context {
	return limitedCtx(auth.CredentialLimits{Accounts: []string{"111"}})
}

func scopedAdmin() context.Context {
	s, _ := estatescope.New([]string{"111"})
	return estatescope.With(adminCtx(), s)
}

// requireRefusedWhenScoped checks an account-limited caller is refused the tool
// and that it is not even listed to them.
func requireRefusedWhenScoped(t *testing.T, h *Handler, ctx context.Context, name string, args map[string]any) {
	t.Helper()
	requireRPCError(t, callTool(t, ctx, h, name, args), codeForbidden)
	require.NotContains(t, listedTools(t, ctx, h), name)
}

// ── get_identity_summary ─────────────────────────────────────────────────────

type fakeIdentity struct {
	census identity.Census
	err    error
	log    *reads
}

func (f fakeIdentity) Census(context.Context) (identity.Census, error) {
	f.log.add("Census")
	return f.census, f.err
}

func TestGetIdentitySummary(t *testing.T) {
	census := identity.Census{
		Humans:      identity.Humans{Distinct: 4, DistinctKnown: true, ConsolePrincipals: 9, ByProvider: map[string]int{"aws": 9}},
		GeneratedAt: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC),
	}
	log := &reads{}
	h := newHandler().WithIdentitySummary(fakeIdentity{census: census, log: log})

	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_identity_summary", nil))
	require.Equal(t, asMap(t, census), got, "MCP returns the census GET /api/identity/summary serves")
	require.Equal(t, []string{"Census"}, log.got())

	// An estate with no identity source says the people count is unknown.
	unmeasured := identity.Census{Humans: identity.Humans{UnknownReason: "no identity source is collected"}}
	got = fencedBody(t, callTool(t, viewerCtx(), newHandler().WithIdentitySummary(fakeIdentity{census: unmeasured, log: &reads{}}), "get_identity_summary", nil))
	humans := got["humans"].(map[string]any)
	require.Equal(t, false, humans["distinct_known"], "0 people unmeasured is not 0 people")
	require.Equal(t, "no identity source is collected", humans["unknown_reason"])

	failing := newHandler().WithIdentitySummary(fakeIdentity{err: errors.New("clickhouse down"), log: &reads{}})
	requireToolError(t, callTool(t, viewerCtx(), failing, "get_identity_summary", nil))

	requireRefusedWhenScoped(t, h, scopedViewer(), "get_identity_summary", nil)
}

// ── get_dspm_summary ─────────────────────────────────────────────────────────

type fakeRunner struct {
	res explore.Result
	err error
	log *reads
}

func (f fakeRunner) RunCypher(context.Context, string, int, int) (explore.Result, error) {
	f.log.add("RunCypher")
	return f.res, f.err
}

func dspmRows() explore.Result {
	return explore.Result{Rows: []map[string]any{{"type": "s3_bucket", "n": int64(3), "class": "pii", "confidence": "asserted"}}}
}

func TestGetDSPMSummary_MatchesRESTAndStatesItsDenominators(t *testing.T) {
	runner := fakeRunner{res: dspmRows(), log: &reads{}}
	h := newHandler().WithDSPMSummary(runner).WithCypherLimit(unlimited{})

	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_dspm_summary", nil))
	rest := restBody(t, explore.NewHandler(nil, runner).DSPMSummary, "/api/dspm/summary")
	require.Equal(t, rest, any(got), "MCP and REST return the same summary from the same graph")

	enc := got["encryption"].(map[string]any)
	for _, k := range []string{"unencrypted", "encrypted", "unknown", "coverage_pct", "observed_types"} {
		require.Contains(t, enc, k, "an encryption figure without its denominator cannot be read")
	}
	require.Contains(t, got, "method")
	require.Contains(t, got, "caveat")
}

func TestGetDSPMSummary_Failures(t *testing.T) {
	truncated := fakeRunner{res: explore.Result{Truncated: true}, log: &reads{}}
	h := newHandler().WithDSPMSummary(truncated).WithCypherLimit(unlimited{})
	requireToolError(t, callTool(t, viewerCtx(), h, "get_dspm_summary", nil))

	broken := fakeRunner{err: errors.New("engine down"), log: &reads{}}
	h = newHandler().WithDSPMSummary(broken).WithCypherLimit(unlimited{})
	requireToolError(t, callTool(t, viewerCtx(), h, "get_dspm_summary", nil))
}

func TestGetDSPMSummary_NeedsAGraphEngineAndALimiter(t *testing.T) {
	require.NotContains(t, listedTools(t, viewerCtx(), newHandler().WithDSPMSummary(nil)), "get_dspm_summary")

	runner := fakeRunner{res: dspmRows(), log: &reads{}}
	h := newHandler().WithDSPMSummary(runner)
	requireRPCError(t, callTool(t, viewerCtx(), h, "get_dspm_summary", nil), codeRateLimited)
	require.Empty(t, runner.log.got(), "a tool without a limiter must not reach the engine")
}

func TestGetDSPMSummary_RefusedToAccountLimitedCallers(t *testing.T) {
	h := newHandler().WithDSPMSummary(fakeRunner{res: dspmRows(), log: &reads{}}).WithCypherLimit(unlimited{})
	requireRefusedWhenScoped(t, h, scopedViewer(), "get_dspm_summary", nil)
}

// ── get_cost_summary ─────────────────────────────────────────────────────────

type fakeCostStatus struct {
	statuses  []costdata.CollectStatus
	spend     costdata.SpendSummary
	savings   costdata.OpportunityReport
	snaps     []costdata.CostSnapshot
	anomalies []costdata.CostAnomaly
	err       error
	spendErr  error
	saveErr   error
	log       *reads
	gotDays   *int
}

func (f fakeCostStatus) Report(context.Context) (costdata.StatusReport, error) {
	f.log.add("Report")
	return costdata.StatusReport{Connectors: f.statuses, Run: costdata.RunState{Known: true, Enabled: true}}, f.err
}

func (f fakeCostStatus) Spend(context.Context) (costdata.SpendSummary, error) {
	f.log.add("Spend")
	return f.spend, f.spendErr
}

func (f fakeCostStatus) Opportunities(context.Context) (costdata.OpportunityReport, error) {
	f.log.add("Opportunities")
	return f.savings, f.saveErr
}

func (f fakeCostStatus) GetSnapshots(_ context.Context, connectorID string, days int) ([]costdata.CostSnapshot, error) {
	f.log.add("GetSnapshots " + connectorID)
	if f.gotDays != nil {
		*f.gotDays = days
	}
	return f.snaps, nil
}

func (f fakeCostStatus) GetAnomalies(_ context.Context, connectorID string) ([]costdata.CostAnomaly, error) {
	f.log.add("GetAnomalies " + connectorID)
	return f.anomalies, nil
}

// costSvc is fakeCostStatus as the costdata handler's service.
type costSvc struct{ fakeCostStatus }

type fakeCostAtRisk struct {
	res                 finding.CostAtRisk
	err                 error
	gotMinScore, gotLim int
	log                 *reads
}

func (f *fakeCostAtRisk) CostAtRisk(_ context.Context, minScore, limit int) (finding.CostAtRisk, error) {
	f.log.add("CostAtRisk")
	f.gotMinScore, f.gotLim = minScore, limit
	return f.res, f.err
}

func costSummaryHandler(st fakeCostStatus, risk *fakeCostAtRisk) *Handler {
	return newHandler().WithCostSummary(st, risk, st, st)
}

func TestGetCostSummary_MatchesRESTAndUsesTheRESTDefaults(t *testing.T) {
	statuses := []costdata.CollectStatus{
		{ConnectorID: "c1", AccountID: "111", Outcome: costdata.OutcomePermissionDenied},
		{ConnectorID: "c2", AccountID: "222", Outcome: "ok", SnapshotsStored: 12, AttemptAt: time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)},
	}
	day := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	spend := costdata.SpendSummary{
		Collected: true, WindowDays: 30, WindowStart: day.AddDate(0, 0, -29), WindowEnd: day, TotalUSD: 412.5,
		Daily:    []costdata.DailySpend{{Date: day, CostUSD: 12.5, Accounts: 1}},
		Services: []costdata.ServiceSpend{{Service: "Amazon S3", CostUSD: 412.5}},
		Accounts: []costdata.AccountSpend{
			{AccountID: "222", AccountKnown: true, CostUSD: 412.5, DaysReported: 30, LatestDate: day, Connectors: []string{"c2"}},
		},
		Connectors: []costdata.ConnectorCoverage{
			{ConnectorID: "c2", Name: "prod", AccountID: "222", AccountKnown: true, Outcome: "ok", Priced: true, Accounts: 1, LatestDate: day},
			{ConnectorID: "c1", Name: "sandbox", AccountID: "111", AccountKnown: true, Outcome: costdata.OutcomePermissionDenied},
		},
	}
	savings := costdata.OpportunityReport{
		MonthlyUSD: 3.65, MonthlyKnown: true, MonthlyIsFloor: true, Priced: 1, NotPriced: 1, PricingBasis: costdata.PricingBasis,
		Items: []costdata.Opportunity{
			{AssetID: "eipalloc-1", Type: "elastic_ip", Reason: "unassociated_ip", Priced: true, MonthlyUSD: 3.65},
			{AssetID: "vol-1", Type: "ebs_volume", Reason: "unattached_volume", NotPricedReason: "the volume type was not collected yet"},
		},
	}
	risk := &fakeCostAtRisk{log: &reads{}, res: finding.CostAtRisk{
		MinScore: finding.CostAtRiskDefaultMinScore, Total: 250, ByType: map[string]int{"rds_instance": 250}, ByProvider: map[string]int{"aws": 250},
		Resources: []finding.CostAtRiskResource{{ResourceID: "db-1", Name: "db", Type: "rds_instance", Provider: "aws", MaxScore: 90, Count: 2}},
	}}
	log := &reads{}
	h := costSummaryHandler(fakeCostStatus{statuses: statuses, spend: spend, savings: savings, log: log}, risk)

	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_cost_summary", nil))
	rest := costdata.NewHandler(costSvc{fakeCostStatus{statuses: statuses, spend: spend, savings: savings, log: &reads{}}})
	require.Equal(t, restBody(t, rest.Status, "/api/cost/status"), any(got["collection"]), "collection is GET /api/cost/status")
	require.Equal(t, restBody(t, rest.Summary, "/api/cost/summary"), any(got["spend"]), "spend is GET /api/cost/summary")
	restSavings := restBody(t, rest.OpportunitiesList, "/api/cost/opportunities").(map[string]any)
	require.Equal(t, restSavings["items"], got["savings_items"], "savings_items is the REST items")
	delete(restSavings, "items")
	require.Equal(t, any(restSavings), got["savings"], "savings is GET /api/cost/opportunities without its items")
	require.NotContains(t, got, "next_cursor", "both items fit one page")
	require.Equal(t, asMap(t, finding.NewCostAtRiskResponse(risk.res)), got["cost_at_risk"])

	sp := got["spend"].(map[string]any)
	require.Equal(t, "actual", sp["kind"])
	require.Equal(t, costdata.CostBasis, sp["basis"], "the basis is stated to agents as on the page")
	require.EqualValues(t, 1, sp["connectors_not_priced"], "a connector with no stored spend is counted as not priced")
	require.Equal(t, false, sp["totals_complete"])
	require.Equal(t, "some connectors have no stored spend", sp["partial_reason"])
	require.EqualValues(t, 412.5, sp["total_usd"])
	require.EqualValues(t, 2, sp["connectors_total"])
	sv := got["savings"].(map[string]any)
	require.Equal(t, "estimated", sv["kind"])
	require.EqualValues(t, 1, sv["not_priced"])
	require.Equal(t, true, sv["monthly_is_floor"], "an unpriced item makes the total a floor")
	item := got["savings_items"].([]any)[1].(map[string]any)
	require.NotContains(t, item, "monthly_usd", "an unpriced item carries no dollar figure, never $0")
	require.Equal(t, "/investigate/assets/vol-1", item["asset_path"])

	require.Equal(t, finding.CostAtRiskDefaultMinScore, risk.gotMinScore)
	require.Equal(t, finding.CostAtRiskDefaultLimit, risk.gotLim)
	require.EqualValues(t, 250, got["cost_at_risk"].(map[string]any)["total"], "the total is the population, not the page")
	require.Equal(t, []string{"Report", "Spend", "Opportunities"}, log.got())
	require.Equal(t, []string{"CostAtRisk"}, risk.log.got())
}

// connector_id adds the Cost page's per-connector panels in their REST shape.
func TestGetCostSummary_ConnectorPanels(t *testing.T) {
	day := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	days := 0
	cost := fakeCostStatus{log: &reads{}, gotDays: &days,
		snaps:     []costdata.CostSnapshot{{ConnectorID: "c1", AccountID: "111", Service: "Amazon EC2", CostUSD: 12.5, PeriodDate: day}},
		anomalies: []costdata.CostAnomaly{{ConnectorID: "c1", Service: "Amazon EC2", LatestCostUSD: 40, RollingAvgUSD: 10, DeltaUSD: 30, PeriodDate: day}}}
	h := costSummaryHandler(cost, &fakeCostAtRisk{log: &reads{}})

	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_cost_summary", map[string]any{"connector_id": "c1"}))
	snaps := restBody(t, costdata.NewHandler(costSvc{cost}).Snapshots, "/api/cost/snapshots?connector_id=c1")
	anoms := restBody(t, costdata.NewHandler(costSvc{cost}).Anomalies, "/api/cost/anomalies?connector_id=c1")
	require.Equal(t, snaps.(map[string]any)["items"], got["snapshots"])
	require.Equal(t, anoms.(map[string]any)["items"], got["anomalies"])
	require.Equal(t, 30, days, "the REST default window")

	fencedBody(t, callTool(t, viewerCtx(), h, "get_cost_summary", map[string]any{"connector_id": "c1", "days": 7}))
	require.Equal(t, 7, days)
	plain := fencedBody(t, callTool(t, viewerCtx(), h, "get_cost_summary", nil))
	require.NotContains(t, plain, "snapshots")

	for _, args := range []map[string]any{{"days": 7}, {"connector_id": "c1", "days": 366}, {"connector_id": "c1", "days": -1}} {
		requireRPCError(t, callTool(t, viewerCtx(), h, "get_cost_summary", args), codeInvalidParams)
	}
}

// The prod shape: ~500 idle resources made the savings list alone over the
// response cap, and the cap showed nothing at all. The list is paged apart,
// so every call answers in full, and paging reads every item once.
func TestGetCostSummary_ALargeSavingsListIsPagedUnderTheCap(t *testing.T) {
	const n = 500
	items := make([]costdata.Opportunity, n)
	for i := range items {
		items[i] = costdata.Opportunity{
			AssetID: fmt.Sprintf("arn:aws:ec2:us-east-1:111111111111:volume/vol-%05d", i), Name: strings.Repeat("n", 40),
			Type: "ebs_volume", Region: "us-east-1", AccountID: "111111111111", Reason: "unattached_volume",
			Evidence: strings.Repeat("e", 200), Action: strings.Repeat("a", 150), Priced: true, MonthlyUSD: float64(n - i),
			PriceBasis: "gp3 list price", Owner: "example-team", OwnerKnown: true, Environment: "dev",
		}
	}
	savings := costdata.OpportunityReport{Items: items, Priced: n, MonthlyKnown: true, MonthlyUSD: 1, PricingBasis: costdata.PricingBasis}
	h := costSummaryHandler(fakeCostStatus{savings: savings, log: &reads{}}, &fakeCostAtRisk{log: &reads{}})

	whole, err := json.Marshal(costdata.NewOpportunitiesResponse(savings, costdata.OpportunityQuery{}))
	require.NoError(t, err)
	require.Greater(t, len(whole), maxResultBytes, "the whole list is over the cap, as in prod")

	seen := map[string]bool{}
	cursor := ""
	for pages := 0; ; pages++ {
		require.Less(t, pages, n, "paging ends")
		args := map[string]any{"limit": maxSavingsLimit}
		if cursor != "" {
			args["cursor"] = cursor
		}
		got := fencedBody(t, callTool(t, viewerCtx(), h, "get_cost_summary", args))
		require.NotContains(t, got, truncatedKey, "a page of the maximum fits the cap")
		require.Contains(t, got, "spend")
		require.EqualValues(t, n, got["savings"].(map[string]any)["items_total"])
		for _, it := range got["savings_items"].([]any) {
			id := it.(map[string]any)["asset_id"].(string)
			require.False(t, seen[id], "%s read twice", id)
			seen[id] = true
		}
		next, _ := got["next_cursor"].(string)
		if next == "" {
			break
		}
		cursor = next
	}
	require.Len(t, seen, n, "every idle resource is read once")

	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_cost_summary", nil))
	require.Len(t, got["savings_items"], defaultSavingsLimit)
	require.Equal(t, strconv.Itoa(defaultSavingsLimit), got["next_cursor"])

	past := fencedBody(t, callTool(t, viewerCtx(), h, "get_cost_summary", map[string]any{"cursor": "9999"}))
	require.Empty(t, past["savings_items"])
	require.EqualValues(t, n, past["savings"].(map[string]any)["items_total"], "past the end still says how many exist")

	for _, args := range []map[string]any{{"limit": maxSavingsLimit + 1}, {"limit": -1}, {"cursor": "x"}} {
		requireRPCError(t, callTool(t, viewerCtx(), h, "get_cost_summary", args), codeInvalidParams)
	}
}

func TestGetCostSummary_FailureOfAnyPartIsAnError(t *testing.T) {
	ok := func() *fakeCostAtRisk { return &fakeCostAtRisk{log: &reads{}} }
	boom := errors.New("pg down")
	for name, st := range map[string]fakeCostStatus{
		"status":  {err: boom, log: &reads{}},
		"spend":   {spendErr: boom, log: &reads{}},
		"savings": {saveErr: costdata.ErrOpportunitiesUnavailable, log: &reads{}},
	} {
		t.Run(name, func(t *testing.T) {
			requireToolError(t, callTool(t, viewerCtx(), costSummaryHandler(st, ok()), "get_cost_summary", nil))
		})
	}

	bad := ok()
	bad.err = finding.ErrCostAtRiskUnsupported
	requireToolError(t, callTool(t, viewerCtx(), costSummaryHandler(fakeCostStatus{log: &reads{}}, bad), "get_cost_summary", nil))
}

func TestGetCostSummary_RefusedToAccountLimitedCallers(t *testing.T) {
	h := costSummaryHandler(fakeCostStatus{log: &reads{}}, &fakeCostAtRisk{log: &reads{}})
	requireRefusedWhenScoped(t, h, scopedViewer(), "get_cost_summary", nil)
}

// ── get_llm_usage ────────────────────────────────────────────────────────────

type fakeLLMUsage struct {
	sum      llmusage.Summary
	err      error
	gotMonth *string
	log      *reads
}

func (f fakeLLMUsage) Summary(_ context.Context, month string) (llmusage.Summary, error) {
	f.log.add("Summary")
	*f.gotMonth = month
	return f.sum, f.err
}

func llmSummary(budget llmusage.Budget) llmusage.Summary {
	return llmusage.Summary{
		Month: "2026-12", Budget: budget, TotalMicroUSD: 5_000_000, InteractiveMicroUSD: 2_000_000,
		Lines: []llmusage.Line{{Purpose: llmusage.PurposeChat, Model: "m", Calls: 3, CostMicroUSD: 5_000_000}},
	}
}

func TestGetLLMUsage_AdminOnlyAndStatesWhenNoBudgetIsSet(t *testing.T) {
	var month string
	log := &reads{}
	unbudgeted := fakeLLMUsage{sum: llmSummary(llmusage.Budget{}), gotMonth: &month, log: log}
	h := newHandler().WithLLMUsage(unbudgeted)

	got := fencedBody(t, callTool(t, adminCtx(), h, "get_llm_usage", nil))
	want := asMap(t, llmusage.NewSummaryResponse(unbudgeted.sum))
	for k, v := range want {
		require.Equal(t, v, got[k], "field %s is the one GET /api/llm/usage serves", k)
	}
	require.Equal(t, false, got["monthly_budget_configured"])
	require.Contains(t, got["budget_note"], "unlimited")
	require.EqualValues(t, 5, got["spent_usd"])
	require.Equal(t, false, got["unrecorded_known"])
	require.Equal(t, "", month, "the current month")

	budgeted := fakeLLMUsage{sum: llmSummary(llmusage.Budget{MonthlyMicroUSD: 50_000_000}), gotMonth: &month, log: &reads{}}
	got = fencedBody(t, callTool(t, adminCtx(), newHandler().WithLLMUsage(budgeted), "get_llm_usage", nil))
	require.Equal(t, true, got["monthly_budget_configured"])
	require.EqualValues(t, 50, got["monthly_budget_usd"])
	require.NotContains(t, got, "budget_note")
}

// Calls recorded before the price source was stored leave the default-price
// list partial; the tool says so instead of an unqualified [].
func TestGetLLMUsage_SaysPriceSourceIsUnknownForEarlierCalls(t *testing.T) {
	var month string
	sum := llmSummary(llmusage.Budget{})
	sum.PriceSourceUnknownForModels, sum.PriceSourceUnknownCalls = []string{"m"}, 3
	h := newHandler().WithLLMUsage(fakeLLMUsage{sum: sum, gotMonth: &month, log: &reads{}})
	got := fencedBody(t, callTool(t, adminCtx(), h, "get_llm_usage", nil))
	require.Equal(t, false, got["price_source_known"])
	require.Contains(t, got["price_source_note"], "unknown for earlier calls")
	require.Equal(t, []any{"m"}, got["price_source_unknown_for_models"])
}

func TestGetLLMUsage_NonAdminAndScopedCallersAreRefused(t *testing.T) {
	var month string
	log := &reads{}
	h := newHandler().WithLLMUsage(fakeLLMUsage{sum: llmSummary(llmusage.Budget{}), gotMonth: &month, log: log})
	for name, ctx := range map[string]context.Context{"viewer": viewerCtx(), "analyst": analystCtx(), "anonymous": context.Background()} {
		requireRPCError(t, callTool(t, ctx, h, "get_llm_usage", nil), codeForbidden)
		_ = name
	}
	require.Empty(t, log.got(), "a refused caller must not reach the ledger")
	requireRefusedWhenScoped(t, h, scopedAdmin(), "get_llm_usage", nil)
}

func TestGetLLMUsage_FailureIsAnError(t *testing.T) {
	var month string
	h := newHandler().WithLLMUsage(fakeLLMUsage{err: errors.New("ledger down"), gotMonth: &month, log: &reads{}})
	requireToolError(t, callTool(t, adminCtx(), h, "get_llm_usage", nil))
}

// Whatever the Cost page can filter, sort or group, get_cost_summary can too,
// with the same answer: the same arguments give the REST body's items,
// groups and totals.
func TestGetCostSummary_SavingsFiltersMatchREST(t *testing.T) {
	savings := costdata.OpportunityReport{
		MonthlyUSD: 9.65, MonthlyKnown: true, Priced: 3, PricingBasis: costdata.PricingBasis,
		Items: []costdata.Opportunity{
			{AssetID: "eip-1", Type: "elastic_ip", Reason: "unassociated_ip", Category: costdata.CategoryHygiene, AccountID: "111111111111", Region: "us-east-1", Priced: true, MonthlyUSD: 3.65},
			{AssetID: "vol-1", Type: "ebs_volume", Reason: "unattached_volume", Category: costdata.CategoryHygiene, AccountID: "111111111111", Region: "eu-west-1", Priced: true, MonthlyUSD: 4},
			{AssetID: "vol-2", Type: "ebs_volume", Reason: "unattached_volume", Category: costdata.CategoryHygiene, AccountID: "222222222222", Region: "eu-west-1", Priced: true, MonthlyUSD: 2},
		},
	}
	st := fakeCostStatus{savings: savings, log: &reads{}}
	h := costSummaryHandler(st, &fakeCostAtRisk{log: &reads{}})
	rest := costdata.NewHandler(costSvc{st})

	args := map[string]any{"account_id": "111111111111", "sort": "saving_asc", "group_by": "region", "limit": 1}
	got := fencedBody(t, callTool(t, viewerCtx(), h, "get_cost_summary", args))
	restSavings := restBody(t, rest.OpportunitiesList, "/api/cost/opportunities?account_id=111111111111&sort=saving_asc&group_by=region&limit=1").(map[string]any)
	require.Equal(t, restSavings["items"], got["savings_items"])
	require.Equal(t, restSavings["next_cursor"], got["next_cursor"])
	delete(restSavings, "items")
	delete(restSavings, "next_cursor")
	require.Equal(t, any(restSavings), got["savings"])

	sv := got["savings"].(map[string]any)
	require.EqualValues(t, 2, sv["items_total"], "the filter counts every match, not the page")
	require.InDelta(t, 7.65, sv["matched_monthly_usd"], 1e-9)
	require.InDelta(t, 9.65, sv["monthly_usd"], 1e-9, "the grand total ignores the filter")
	require.Len(t, sv["groups"], 2)
	require.Equal(t, "eip-1", got["savings_items"].([]any)[0].(map[string]any)["asset_id"], "smallest first")

	for _, bad := range []map[string]any{{"sort": "name"}, {"group_by": "owner"}} {
		requireRPCError(t, callTool(t, viewerCtx(), h, "get_cost_summary", bad), codeInvalidParams)
	}
}

// dns_dangling narrows get_cost_summary's savings exactly as it narrows GET
// /api/cost/opportunities, and an item whose DNS link is unknown matches
// neither value.
func TestGetCostSummary_DNSDanglingMatchesREST(t *testing.T) {
	savings := costdata.OpportunityReport{
		MonthlyUSD: 19.725, MonthlyKnown: true, Priced: 3, PricingBasis: costdata.PricingBasis,
		Items: []costdata.Opportunity{
			{AssetID: "eip-1", Type: "elastic_ip", Reason: "unassociated_ip", Category: costdata.CategoryHygiene, Priced: true, MonthlyUSD: 3.65,
				DNSKnown: true, DNSFindingsKnown: true, DNSRecords: []costdata.DNSRecordLink{{RecordID: "Z1/A/www.example.com", RecordType: "A"}}},
			{AssetID: "lb-1", Type: "load_balancer", Reason: "idle_load_balancer", Category: costdata.CategoryHygiene, Priced: true, MonthlyUSD: 16.425, DNSKnown: true},
			{AssetID: "lb-2", Type: "load_balancer", Reason: "idle_load_balancer", Category: costdata.CategoryHygiene, Priced: true, MonthlyUSD: 16.425},
		},
	}
	st := fakeCostStatus{savings: savings, log: &reads{}}
	h := costSummaryHandler(st, &fakeCostAtRisk{log: &reads{}})
	rest := costdata.NewHandler(costSvc{st})

	for _, v := range []bool{true, false} {
		got := fencedBody(t, callTool(t, viewerCtx(), h, "get_cost_summary", map[string]any{"dns_dangling": v}))
		restSavings := restBody(t, rest.OpportunitiesList, fmt.Sprintf("/api/cost/opportunities?dns_dangling=%t&limit=50", v)).(map[string]any)
		require.Equal(t, restSavings["items"], got["savings_items"], "dns_dangling=%t", v)
		items := got["savings_items"].([]any)
		require.Len(t, items, 1, "dns_dangling=%t: the unknown lb-2 matches neither", v)
		want := map[bool]string{true: "eip-1", false: "lb-1"}[v]
		require.Equal(t, want, items[0].(map[string]any)["asset_id"])
	}
	requireRPCError(t, callTool(t, viewerCtx(), h, "get_cost_summary", map[string]any{"dns_dangling": "yes"}), codeInvalidParams)
}
