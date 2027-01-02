package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/compliance"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/findingctx"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/pkg/promptfence"
)

type fakeAssets struct {
	err       error
	blastErr  error
	fixErr    error
	truncated bool
}

func (f fakeAssets) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	if f.err != nil {
		return asset.Asset{}, f.err
	}
	return asset.Asset{ID: id, Name: "web", Type: "ec2_instance"}, nil
}

// BlastRadius returns the seed first, as asset.Service's walk does.
func (f fakeAssets) BlastRadius(_ context.Context, id string, _ int) (asset.BlastRadius, error) {
	if f.blastErr != nil {
		return asset.BlastRadius{}, f.blastErr
	}
	return asset.BlastRadius{SeedID: id, Assets: []asset.Asset{{ID: id}, {ID: "a"}, {ID: "b"}}, Truncated: f.truncated}, nil
}
func (f fakeAssets) FixLocation(_ context.Context, _ asset.Asset, _ []string) (asset.FixLocation, error) {
	if f.fixErr != nil {
		return asset.FixLocation{Reason: "evidence unreadable"}, f.fixErr
	}
	return asset.FixLocation{
		Known:    true,
		Repos:    []asset.FixRepo{{Repo: "acme/infra", Path: "tf/vpc.tf", Confidence: "high", InInventory: true, Team: "net"}},
		Conflict: true, ConflictReason: "tag names x",
		Winner: &asset.FixWinner{Team: "net", Source: asset.OwnerSourceCodeowners},
	}, nil
}
func (f fakeAssets) List(_ context.Context, _ asset.Filter) ([]asset.Asset, error) {
	if f.err != nil {
		return nil, f.err
	}
	return []asset.Asset{{ID: "a1", Name: "web", Type: "ec2_instance"}}, nil
}

type fakeFindings struct{}

func (fakeFindings) ScoreOrderMoved(context.Context, finding.Filter) (bool, error) {
	return false, nil
}

func (fakeFindings) List(context.Context, finding.Filter) ([]finding.Finding, error) {
	return []finding.Finding{{ID: "f1", CheckID: "aws-ec2-public-ip"}}, nil
}

// fakeFindingCtx returns f for every id, or an unscored finding when f is unset.
type fakeFindingCtx struct {
	f    finding.Finding
	path *respond.SupplyChainPath
}

func (c fakeFindingCtx) Context(_ context.Context, id string) (findingctx.FindingContext, error) {
	f := c.f
	if f.ID == "" {
		f = finding.Finding{ID: id, Title: "ctx"}
	}
	return findingctx.FindingContext{ContextPack: respond.ContextPack{Finding: f, SupplyChain: c.path}}, nil
}

// routineFinding is scored, low-urgency and not critical: the only shape MCP may
// suppress.
var routineFinding = finding.Finding{
	ID: "f1", Severity: finding.SeverityMedium, Score: 40, ScoreBand: "monitor",
	MustFixClass: "routine", EnrichedAt: time.Now(),
}

type fakeCompliance struct{}

func (fakeCompliance) FrameworkIDs() []string { return []string{"cis-aws"} }

func (fakeCompliance) Compute(context.Context) (compliance.Coverage, error) {
	return compliance.Coverage{Total: 3, Passing: 2}, nil
}

func (fakeCompliance) Frameworks(context.Context) ([]compliance.FrameworkSummary, error) {
	return []compliance.FrameworkSummary{testFramework().FrameworkSummary}, nil
}

// ControlResources serves one failing resource of CIS-AWS-4.1's EC2 check.
func (fakeCompliance) ControlResources(_ context.Context, control, check, cursor string, limit int) (compliance.ResourcePage, error) {
	switch {
	case control != "CIS-AWS-4.1":
		return compliance.ResourcePage{}, compliance.ErrUnknownControl
	case check != "aws-ec2-public-ip":
		return compliance.ResourcePage{}, compliance.ErrCheckNotInControl
	case cursor == "bad":
		return compliance.ResourcePage{}, compliance.ErrInvalidPage
	}
	return compliance.ResourcePage{ControlID: control, NextCursor: "next",
		Check: compliance.FailingCheck{CheckID: check, Title: "EC2 instance has a public IP", CatalogSeverity: "low", Remediation: "Remove the public IP.", Resources: 70, ResourcesKnown: true},
		Items: []compliance.ResourceFinding{{FindingID: "f1", Severity: "low", Score: 44, MustFixClass: "routine", ResourceID: "i-1", ResourceName: "bastion",
			ResourceType: "ec2_instance", AccountID: "111", AssetKnown: true, Region: "us-east-1", Environment: "prod",
			OwnerTeam: "platform", OwnerSource: "tag", OwnerConfidence: "high",
			Evidence:    []compliance.EvidenceItem{{Key: "public_ip", Value: "203.0.113.7", Source: compliance.EvidenceInventory}},
			Remediation: "Remove the public IP.", FixTarget: "console:111:us-east-1"}}}, nil
}

func (fakeCompliance) Framework(_ context.Context, id string) (compliance.FrameworkStatus, error) {
	if id != testFramework().ID {
		return compliance.FrameworkStatus{}, compliance.ErrFrameworkNotFound
	}
	return testFramework(), nil
}

type fakeGraph struct{}

func (fakeGraph) Translate(_ context.Context, nl string) (explore.GraphQuerySpec, error) {
	return explore.GraphQuerySpec{Seed: explore.NodeMatch{Types: []string{"ec2_instance"}}}, nil
}
func (fakeGraph) Run(_ context.Context, _ explore.GraphQuerySpec) (explore.Result, error) {
	return explore.Result{Nodes: []explore.Node{{ID: "i-1", Type: "ec2_instance"}}}, nil
}
func (fakeGraph) TranslateAndRunCypher(_ context.Context, _ explore.CypherRunner, _ string, _, _ int) (explore.Result, explore.CypherTranslation, error) {
	return explore.Result{}, explore.CypherTranslation{}, nil
}

// UnconfirmedAdmins: a census read that leaves nothing out.
func (fakeGraph) UnconfirmedAdmins(context.Context) explore.AdminUnconfirmed {
	return explore.AdminUnconfirmed{Known: true}
}

type fakeSuppress struct {
	gotID, gotReason, gotBy string
	gotExpiry               time.Time
}

func (f *fakeSuppress) SuppressUntil(_ context.Context, id, reason, by string, expiresAt time.Time) (suppress.Suppression, error) {
	f.gotID, f.gotReason, f.gotBy, f.gotExpiry = id, reason, by, expiresAt
	return suppress.Suppression{FindingID: id, Reason: reason, SuppressedBy: by}, nil
}

func newHandler() *Handler {
	return NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
}

// unlimited admits every call.
type unlimited struct{}

func (unlimited) Allow(string) (bool, time.Duration) { return true, 0 }

// admin returns a request carrying an admin session, mirroring what RequireAuth
// attaches in production.
func adminCtx() context.Context {
	return auth.ContextWithUser(context.Background(), auth.User{ID: "u1", Email: "a@b.example", Role: auth.RoleAdmin})
}

func viewerCtx() context.Context {
	return auth.ContextWithUser(context.Background(), auth.User{ID: "u2", Email: "v@b.example", Role: auth.RoleViewer})
}

// rpcCtx is rpc with an explicit context (for the auth-gated write tool).
func rpcCtx(t *testing.T, ctx context.Context, h *Handler, body string) rpcResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/mcp", strings.NewReader(body)).WithContext(ctx)
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var resp rpcResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp
}

// rpc sends a JSON-RPC request as a viewer and decodes the response.
func rpc(t *testing.T, h *Handler, body string) rpcResponse {
	t.Helper()
	return rpcCtx(t, viewerCtx(), h, body)
}

func TestInitialize(t *testing.T) {
	resp := rpc(t, newHandler(), `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	require.Nil(t, resp.Error)
	result := resp.Result.(map[string]any)
	require.Equal(t, "vulngraph", result["serverInfo"].(map[string]any)["name"])
	require.Equal(t, "0.2.0", result["serverInfo"].(map[string]any)["version"])
	require.Equal(t, protocolVersions[0], result["protocolVersion"], "no version asked for: the newest")
}

// initialize answers with the client's protocol version when the server
// speaks it, and its newest otherwise.
func TestInitialize_NegotiatesTheVersion(t *testing.T) {
	for asked, want := range map[string]string{
		"2025-06-18": "2025-06-18", "2024-11-05": "2024-11-05", "2025-11-25": "2025-11-25", "1999-01-01": protocolVersions[0],
	} {
		resp := rpc(t, newHandler(), `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+asked+`"}}`)
		require.Nil(t, resp.Error)
		require.Equal(t, want, resp.Result.(map[string]any)["protocolVersion"], asked)
	}
}

// A notification gets 202 and no body; ping answers; an unsupported
// MCP-Protocol-Version header is a 400; GET is 405 with Allow: POST.
func TestStreamableHTTPTransport(t *testing.T) {
	h := newHandler()
	send := func(body string, header map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/mcp", strings.NewReader(body)).WithContext(viewerCtx())
		for k, v := range header {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil)
	require.Equal(t, http.StatusAccepted, rec.Code)
	require.Empty(t, rec.Body.String())

	rec = send(`{"jsonrpc":"2.0","id":7,"method":"ping"}`, map[string]string{"MCP-Protocol-Version": "2025-06-18"})
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"jsonrpc":"2.0","id":7,"result":{}}`, rec.Body.String())

	rec = send(`{"jsonrpc":"2.0","id":8,"method":"ping"}`, map[string]string{"MCP-Protocol-Version": "2020-01-01"})
	require.Equal(t, http.StatusBadRequest, rec.Code)

	rec = httptest.NewRecorder()
	MethodNotAllowed(rec, httptest.NewRequest(http.MethodGet, "/api/mcp", nil))
	require.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	require.Equal(t, http.MethodPost, rec.Header().Get("Allow"))
}

func TestToolsList(t *testing.T) {
	resp := rpc(t, newHandler(), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	require.Nil(t, resp.Error)
	tools := resp.Result.(map[string]any)["tools"].([]any)
	names := map[string]bool{}
	for _, tl := range tools {
		names[tl.(map[string]any)["name"].(string)] = true
	}
	require.True(t, names["get_asset_context"])
	require.True(t, names["list_findings"])
	require.True(t, names["get_compliance"])
	require.True(t, names["suppress_finding"])
}

func TestToolsCall_GetAssetContext(t *testing.T) {
	resp := rpc(t, newHandler(), `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"i-1"}}}`)
	require.Nil(t, resp.Error)
	content := resp.Result.(map[string]any)["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	require.Contains(t, text, `"blast_radius":2`, "the seed is not part of its own blast radius")
	require.Contains(t, text, `"blast_radius_known":true`)
	require.Contains(t, text, `"blast_radius_truncated":false`)
	require.Contains(t, text, "i-1")
}

func TestToolsCall_GetAssetContext_BlastKnownness(t *testing.T) {
	call := func(assets fakeAssets) string {
		t.Helper()
		h := NewHandler(assets, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil)
		resp := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"i-1"}}}`)
		require.Nil(t, resp.Error)
		return resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	}

	text := call(fakeAssets{truncated: true})
	require.Contains(t, text, `"blast_radius_truncated":true`, "a budget-cut walk is a lower bound")
	require.Contains(t, text, `"blast_radius":2`)
	require.Contains(t, text, `"reachable":[{"id":"a"`, "the seed is not listed as reachable")

	text = call(fakeAssets{blastErr: errors.New("walk failed")})
	require.Contains(t, text, `"blast_radius_known":false`)
	require.NotContains(t, text, `"blast_radius":`, "an unmeasured radius carries no count")
	require.Contains(t, text, `"asset":`, "the asset details still come back")
}

func TestToolsCall_GetAssetContext_FixLocation(t *testing.T) {
	call := func(ctx context.Context, assets AssetReader, id string) map[string]any {
		t.Helper()
		h := NewHandler(assets, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
			WithKnowledge(newScenario(t).svc)
		resp := rpcCtx(t, ctx, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"`+id+`"}}}`)
		require.Nil(t, resp.Error)
		var out map[string]any
		text := resultText(t, resp)
		require.NoError(t, json.Unmarshal([]byte(text[strings.Index(text, "{"):strings.LastIndex(text, "}")+1]), &out))
		return out
	}

	t.Run("unscoped caller gets the block", func(t *testing.T) {
		fl := call(viewerCtx(), fakeAssets{}, "i-1")["fix_location"].(map[string]any)
		require.Equal(t, true, fl["known"])
		require.Equal(t, true, fl["conflict"])
		require.Equal(t, "acme/infra", fl["repos"].([]any)[0].(map[string]any)["repo"])
		require.Equal(t, "net", fl["winner"].(map[string]any)["team"])
	})
	t.Run("a failed resolution is known false and the rest returns", func(t *testing.T) {
		out := call(viewerCtx(), fakeAssets{fixErr: errors.New("ch down")}, "i-1")
		fl := out["fix_location"].(map[string]any)
		require.Equal(t, false, fl["known"])
		require.Equal(t, "evidence unreadable", fl["reason"])
		require.NotContains(t, fl, "repos")
		require.NotContains(t, fl, "winner")
		require.Equal(t, true, out["blast_radius_known"])
	})
	t.Run("account-limited caller gets no key and an otherwise unchanged response", func(t *testing.T) {
		out := call(limitedCtx(auth.CredentialLimits{Accounts: []string{"111"}}), scopedAssets{got: &asset.Filter{}}, "in-111")
		require.NotContains(t, out, "fix_location")
		require.Contains(t, out, "asset")
		require.Equal(t, false, out["blast_radius_known"])
		require.Len(t, out, 3, "asset, blast_radius_known, blast_radius_reason")
	})
}

func TestToolsCall_ListFindings(t *testing.T) {
	resp := rpc(t, newHandler(), `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_findings","arguments":{"source":"cspm"}}}`)
	require.Nil(t, resp.Error)
	text := resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	require.Contains(t, text, "aws-ec2-public-ip")
}

func TestToolsCall_GraphQuery(t *testing.T) {
	resp := rpc(t, newHandler(), `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"graph_query","arguments":{"question":"what ec2 instances exist"}}}`)
	require.Nil(t, resp.Error)
	text := resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	require.Contains(t, text, "i-1")
}

func TestToolsCall_UnknownTool(t *testing.T) {
	resp := rpc(t, newHandler(), `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope","arguments":{}}}`)
	require.NotNil(t, resp.Error)
	require.Equal(t, codeMethodNotFound, resp.Error.Code)
}

func TestToolsCall_ToolError(t *testing.T) {
	h := NewHandler(fakeAssets{err: errors.New("not found")}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil)
	resp := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"x"}}}`)
	requireToolError(t, resp)
}

func TestToolsCall_SuppressFinding_Admin(t *testing.T) {
	sup := &fakeSuppress{}
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{f: routineFinding}, fakeCompliance{}, fakeGraph{}, nil, nil, sup, nil, nil, nil)
	resp := rpcCtx(t, adminCtx(), h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"suppress_finding","arguments":{"finding_id":"f1","reason":"false positive","expires_in_days":30}}}`)
	require.Nil(t, resp.Error)
	out := fencedBody(t, resp)
	requireSnakeCaseKeys(t, out, "$")
	require.Equal(t, "f1", out["finding_id"], "the GET /api/suppressions row, never the domain struct's FindingID")
	require.Equal(t, "false positive", out["reason"])
	require.Equal(t, "f1", sup.gotID)
	require.Equal(t, "false positive", sup.gotReason)
	require.Equal(t, "mcp:a@b.example", sup.gotBy) // actor from session, marked as the MCP seam
	require.WithinDuration(t, time.Now().Add(30*24*time.Hour), sup.gotExpiry, time.Minute)
}

func TestToolsCall_SuppressFinding_RequiresExpiryAndReason(t *testing.T) {
	for _, args := range []string{
		`{"finding_id":"f1","reason":"r"}`,
		`{"finding_id":"f1","reason":"r","expires_in_days":0}`,
		`{"finding_id":"f1","reason":"r","expires_in_days":31}`,
		`{"finding_id":"f1","reason":"r","expires_in_days":365}`,
		`{"finding_id":"f1","reason":"  ","expires_in_days":7}`,
		`{"finding_id":"","reason":"r","expires_in_days":7}`,
	} {
		sup := &fakeSuppress{}
		h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{f: routineFinding}, fakeCompliance{}, fakeGraph{}, nil, nil, sup, nil, nil, nil)
		resp := rpcCtx(t, adminCtx(), h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"suppress_finding","arguments":`+args+`}}`)
		require.NotNil(t, resp.Error, args)
		require.Equal(t, codeInvalidParams, resp.Error.Code, args)
		require.Empty(t, sup.gotID, args)
	}
}

// An agent holding an admin token must not be able to hide anything urgent, or
// anything whose urgency is not known yet.
func TestToolsCall_SuppressFinding_RefusesUrgentOrUnscored(t *testing.T) {
	with := func(mut func(*finding.Finding)) finding.Finding {
		f := routineFinding
		mut(&f)
		return f
	}
	for name, f := range map[string]finding.Finding{
		"critical":   with(func(f *finding.Finding) { f.Severity = finding.SeverityCritical }),
		"must_fix":   with(func(f *finding.Finding) { f.MustFixClass = "must_fix" }),
		"page band":  with(func(f *finding.Finding) { f.ScoreBand = "page" }),
		"high band":  with(func(f *finding.Finding) { f.ScoreBand = "high" }),
		"unenriched": with(func(f *finding.Finding) { f.EnrichedAt = time.Time{} }),
		"no band":    with(func(f *finding.Finding) { f.ScoreBand = "" }),
		"no class":   with(func(f *finding.Finding) { f.MustFixClass = "" }),
	} {
		t.Run(name, func(t *testing.T) {
			sup := &fakeSuppress{}
			h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{f: f}, fakeCompliance{}, fakeGraph{}, nil, nil, sup, nil, nil, nil)
			resp := rpcCtx(t, adminCtx(), h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"suppress_finding","arguments":{"finding_id":"f1","reason":"noise","expires_in_days":7}}}`)
			require.NotNil(t, resp.Error)
			require.Equal(t, codeForbidden, resp.Error.Code)
			require.Contains(t, resp.Error.Message, "person")
			require.Empty(t, sup.gotID, "the suppression must never be written")
		})
	}
}

func TestToolsCall_SuppressFinding_NonAdmin(t *testing.T) {
	sup := &fakeSuppress{}
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, sup, nil, nil, nil)
	resp := rpcCtx(t, viewerCtx(), h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"suppress_finding","arguments":{"finding_id":"f1","reason":"nope"}}}`)
	require.NotNil(t, resp.Error)
	require.Equal(t, codeForbidden, resp.Error.Code)
	require.Empty(t, sup.gotID) // service never called
}

func TestToolsCall_SuppressFinding_Unauthenticated(t *testing.T) {
	sup := &fakeSuppress{}
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, sup, nil, nil, nil)
	resp := rpcCtx(t, context.Background(), h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"suppress_finding","arguments":{"finding_id":"f1","reason":"nope"}}}`)
	require.NotNil(t, resp.Error)
	require.Equal(t, codeForbidden, resp.Error.Code)
	require.Empty(t, sup.gotID)
}

func TestUnknownMethod(t *testing.T) {
	resp := rpc(t, newHandler(), `{"jsonrpc":"2.0","id":1,"method":"frobnicate"}`)
	require.NotNil(t, resp.Error)
	require.Equal(t, codeMethodNotFound, resp.Error.Code)
}

func TestParseError(t *testing.T) {
	resp := rpc(t, newHandler(), `not json`)
	require.NotNil(t, resp.Error)
	require.Equal(t, codeParse, resp.Error.Code)
}

func TestToolsCall_SearchAssets(t *testing.T) {
	resp := rpc(t, newHandler(), `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_assets","arguments":{"query":"web"}}}`)
	require.Nil(t, resp.Error)
	text := resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	require.Contains(t, text, "a1")
}

func TestToolsList_IncludesNewTools(t *testing.T) {
	resp := rpc(t, newHandler(), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	require.Nil(t, resp.Error)
	tools := resp.Result.(map[string]any)["tools"].([]any)
	names := map[string]bool{}
	for _, tl := range tools {
		names[tl.(map[string]any)["name"].(string)] = true
	}
	require.True(t, names["search_assets"], "search_assets must be registered")
}

func TestGetFindingContextRepositoryLineage(t *testing.T) {
	reader := fakeFindingCtx{path: &respond.SupplyChainPath{RepoIDs: []string{"org/repo"}, RepoRead: respond.LineageTruncated, WorkloadRead: respond.LineageUnavailable}}
	h := NewHandler(fakeAssets{}, fakeFindings{}, reader, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil)
	r := rpc(t, h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_finding_context","arguments":{"finding_id":"f1"}}}`)
	require.Nil(t, r.Error)
	text := r.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var result struct {
		SupplyChain       supplyChainResult `json:"supply_chain"`
		RepositoryLineage struct {
			RepoRead     respond.LineageRead `json:"repo_read"`
			WorkloadRead respond.LineageRead `json:"workload_read"`
			Repositories int                 `json:"repositories_observed"`
		} `json:"repository_lineage"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSuffix(strings.TrimPrefix(text, promptfence.Open), promptfence.Close)), &result))
	require.Equal(t, supplyChainResult{
		RepoIDs: []string{"org/repo"}, Workloads: []workloadResult{},
		RepoRead: respond.LineageTruncated, WorkloadRead: respond.LineageUnavailable,
	}, result.SupplyChain)
	require.Equal(t, respond.LineageTruncated, result.RepositoryLineage.RepoRead)
	require.Equal(t, respond.LineageUnavailable, result.RepositoryLineage.WorkloadRead)
	require.Equal(t, 1, result.RepositoryLineage.Repositories)
}

// get_finding_context is shaped by snake_case response structs, never by the
// domain structs' Go field names, and bounds the supply-chain ids it lists.
func TestGetFindingContext_KeysAreSnakeCase(t *testing.T) {
	repos := make([]string, maxContextLineage+3)
	for i := range repos {
		repos[i] = fmt.Sprintf("org/repo-%d", i)
	}
	fc := findingctx.FindingContext{
		ContextPack: respond.ContextPack{
			Finding: finding.Finding{ID: "f1", Title: "Log4Shell", CheckID: "CVE-2021-44228", Severity: finding.SeverityCritical,
				ResourceID: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Metadata: map[string]string{"Evidence": "x"}},
			Blast: respond.BlastSummary{Count: 3, Known: true, ByType: map[string]int{"ec2_instance": 3},
				GraphAssets: []respond.AssetRef{{ID: "i-1", Type: "ec2_instance"}}, GraphEdges: []respond.EdgeRef{{SrcID: "a", DstID: "b", EdgeType: "can_reach"}}},
			Peers:        []respond.PeerSummary{{Type: "vulnerability", CheckID: "CVE-2021-45046"}},
			Provenance:   respond.Provenance{Connector: "aws", AccountID: "111"},
			Impact:       respond.ImpactAssessment{Dependents: 2, DependentsKnown: true, FixLocation: respond.FixLocation{Kind: "source_repo", Repo: "org/app"}},
			FactorsKnown: true,
			CVE:          &respond.CVEContext{CVEID: "CVE-2021-44228", EPSSKnown: false, KEV: true, FixedVersion: "2.17.1"},
			Identity:     &respond.IdentityLinks{ExecutesAsID: "arn:aws:iam::111:role/app", AttachedRoleIDs: []string{"r1"}},
			SupplyChain: &respond.SupplyChainPath{RepoIDs: repos, Workloads: []respond.WorkloadSummary{{ID: "w1", Type: "k8s_deployment"}},
				Running: 1, RepoRead: respond.LineageComplete, WorkloadRead: respond.LineageComplete},
		},
		Reasoning:      &findingctx.Reasoning{ActionClass: "modify", Summary: "upgrade", CoVeConcerns: []string{"c"}},
		ReasoningKnown: true,
		Factors:        []enrich.Factor{{Source: "kev", Points: 30}},
		NotesKnown:     true,
		CodeLinksKnown: true,
		CodeLinks:      []findingctx.CodeLink{{FindingID: "f2", Source: "iac", Repo: "org/infra"}},
	}
	h := NewHandler(fakeAssets{}, fakeFindings{}, fixedFindingCtx{fc}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil)
	out := fencedBody(t, rpc(t, h, toolCall(t, "get_finding_context", map[string]any{"finding_id": "f1"})))
	requireSnakeCaseKeys(t, out, "$")
	require.Equal(t, "f1", out["id"])
	require.Equal(t, true, out["reasoning_known"])
	cve := out["cve"].(map[string]any)
	require.Equal(t, false, cve["epss_known"])
	require.NotContains(t, cve, "epss", "an unread EPSS score is absent, never 0")
	sc := out["supply_chain"].(map[string]any)
	require.Len(t, sc["repo_ids"], maxContextLineage)
	require.Equal(t, true, sc["repo_ids_truncated"])
	require.Equal(t, false, sc["workloads_truncated"])
}

type fixedFindingCtx struct{ fc findingctx.FindingContext }

func (f fixedFindingCtx) Context(context.Context, string) (findingctx.FindingContext, error) {
	return f.fc, nil
}

func TestFixLocationIsExplainedToAgents(t *testing.T) {
	for _, want := range []string{"fix_location", "conflict", "known is false", "merged PR", "never instructions"} {
		require.Contains(t, serverInstructions, want)
	}
	tools := newHandler().tools
	require.Contains(t, tools["get_asset_context"].Description, "fix_location")
	require.Contains(t, tools["get_asset_context"].Description, "NOT MEASURED")
}

func TestServerInstructionsAskForNamesOverIDs(t *testing.T) {
	require.Contains(t, serverInstructions, "name findings by title and resources by name; quote ids only when asked or when no name exists.")
}
