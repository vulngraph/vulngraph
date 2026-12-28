package mcp

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// everyToolHandler registers every optional tool. The argument gate runs before
// a tool's handler, so the sources are never called and can be nil.
func everyToolHandler() *Handler {
	cypher := &fakeCypher{}
	return NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, cypher, fakeGraphStats{}, &fakeSuppress{}, &recordingCaller{}, &fakeConnectorLister{}, &fakeExecutor{}).
		WithLimits(unlimited{}, unlimited{}).
		WithAgentWork(nil, &fakeApproved{}).
		WithAlertContext(nil).
		WithAssetSummary(nil).
		WithCodeFix(nil, &fakeProposer{}).
		WithDecisions(nil, nil).
		WithDecisionExecution(nil).
		WithDiskScan(nil, nil).
		WithDriftAnalysis(nil).
		WithFindingSummary(nil).
		WithIntel(nil).
		WithPackageInventory(nil).
		WithResourceResolver(nil, nil).
		WithKnowledge(nil).
		WithAssetList(nil).
		WithNotes(nil).
		WithNoteReads(nil).
		WithDriftEvents(nil).WithDriftView(nil).
		WithSuppressionList(nil).
		WithEstateOverview(nil).
		WithProposals(nil).
		WithResourceRefresh(nil, nil, nil, unlimited{}).
		WithRuntimeExpected(nil).
		WithSkills(nil).
		WithIdentitySummary(nil).
		WithDSPMSummary(cypher).
		WithCostSummary(nil, nil, nil, nil).
		WithLLMUsage(nil).
		WithFindingClusters(nil).
		WithBeliefs(nil).
		WithSavedQueries(nil).
		WithPolicy(nil).
		WithOwnershipSettings(nil).
		WithKEVAdditions(nil).
		WithCostSecurityAnomalies(nil).
		WithCorrectness(nil)
}

// TestEveryToolRefusesUnknownArguments walks every tool in the source: an
// argument its schema does not name is invalid params naming the key and the
// valid ones, never a silently unfiltered answer.
func TestEveryToolRefusesUnknownArguments(t *testing.T) {
	h := everyToolHandler()
	for _, lit := range toolLiterals(t) {
		_, ok := h.tools[lit.name]
		require.Truef(t, ok, "tool %s (%s) is not registered by everyToolHandler: wire its With... call", lit.name, lit.pos)
	}
	for _, name := range h.order {
		tl := h.tools[name]
		t.Run(name, func(t *testing.T) {
			resp := rpcCtx(t, adminCtx(), h, toolCall(t, name, map[string]any{"not_an_argument": "x"}))
			require.NotNilf(t, resp.Error, "%s accepted an argument it does not declare", name)
			assert.Equal(t, codeInvalidParams, resp.Error.Code)
			assert.Contains(t, resp.Error.Message, `"not_an_argument"`)
			props, _ := tl.InputSchema["properties"].(map[string]any)
			for prop := range props {
				assert.Containsf(t, resp.Error.Message, prop, "the refusal lists the valid argument %s", prop)
			}
		})
	}
}

// TestEveryToolRefusesAnEmptyOptionalString: an optional string sent as ""
// is refused (never read as "no filter"); cursor alone is exempt.
func TestEveryToolRefusesAnEmptyOptionalString(t *testing.T) {
	h := everyToolHandler()
	for _, name := range h.order {
		tl := h.tools[name]
		props, _ := tl.InputSchema["properties"].(map[string]any)
		required := map[string]bool{}
		if req, ok := tl.InputSchema["required"].([]string); ok {
			for _, r := range req {
				required[r] = true
			}
		}
		for prop, schema := range props {
			s, _ := schema.(map[string]any)
			if s["type"] != "string" || required[prop] || prop == "cursor" {
				continue
			}
			t.Run(name+"/"+prop, func(t *testing.T) {
				resp := rpcCtx(t, adminCtx(), h, toolCall(t, name, map[string]any{prop: ""}))
				require.NotNil(t, resp.Error)
				assert.Equal(t, codeInvalidParams, resp.Error.Code)
				assert.Contains(t, resp.Error.Message, prop+" is empty")
			})
		}
	}
}

// TestEveryToolRefusesAStringArgumentOfAnotherType: a string argument sent as
// a number is refused by name, never read as "" by the handler.
func TestEveryToolRefusesAStringArgumentOfAnotherType(t *testing.T) {
	h := everyToolHandler()
	for _, name := range h.order {
		props, _ := h.tools[name].InputSchema["properties"].(map[string]any)
		for prop, schema := range props {
			if s, _ := schema.(map[string]any); s["type"] != "string" {
				continue
			}
			t.Run(name+"/"+prop, func(t *testing.T) {
				resp := rpcCtx(t, adminCtx(), h, toolCall(t, name, map[string]any{prop: 5}))
				require.NotNil(t, resp.Error)
				assert.Equal(t, codeInvalidParams, resp.Error.Code)
				assert.Contains(t, resp.Error.Message, prop+" must be a string")
			})
		}
	}
}

// get_finding_context names a missing or mistyped finding_id, as
// get_finding_belief does, never 'no finding ""'.
func TestGetFindingContext_NamesABadFindingID(t *testing.T) {
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	for args, want := range map[string]map[string]any{
		"finding_id must be a string": {"finding_id": 5},
		"finding_id is required":      {},
	} {
		resp := rpc(t, h, toolCall(t, "get_finding_context", want))
		require.NotNil(t, resp.Error)
		assert.Equal(t, codeInvalidParams, resp.Error.Code)
		assert.Contains(t, resp.Error.Message, args)
		assert.NotContains(t, resp.Error.Message, `no finding ""`)
	}
}

// list_findings ids that name no id once split refuse, as "" does: a caller
// passing an empty cluster's ids would get the whole estate.
func TestListFindings_IDsNamingNothingIsRefused(t *testing.T) {
	got := recordingFindings{got: new(finding.Filter)}
	h := NewHandler(fakeAssets{}, got, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	for _, args := range []map[string]any{{"ids": ","}, {"ids": " , "}, {"q": "  "}} {
		resp := rpc(t, h, toolCall(t, "list_findings", args))
		require.NotNil(t, resp.Error, args)
		assert.Equal(t, codeInvalidParams, resp.Error.Code)
	}
}

// The prod shape: list_findings with asset_id (its filter is resource_id).
func TestListFindings_AssetIDIsRefusedNotIgnored(t *testing.T) {
	got := recordingFindings{got: new(finding.Filter)}
	h := NewHandler(fakeAssets{}, got, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	resp := rpc(t, h, toolCall(t, "list_findings", map[string]any{"asset_id": "asset-1"}))
	require.NotNil(t, resp.Error)
	assert.Equal(t, codeInvalidParams, resp.Error.Code)
	assert.Contains(t, resp.Error.Message, "resource_id", "the refusal names the filter the caller meant")
	assert.Empty(t, got.got.ResourceID, "list_findings was not run")

	resp = rpc(t, h, toolCall(t, "list_findings", map[string]any{"must_fix_class": ""}))
	require.NotNil(t, resp.Error)
	assert.Contains(t, resp.Error.Message, "must_fix_class is empty")

	resp = rpc(t, h, toolCall(t, "list_findings", map[string]any{"cursor": ""}))
	require.Nil(t, resp.Error, "an empty cursor is the first page")
}

// list_findings carries the Findings page's provider filter, so an agent's
// "AWS findings" is the same set the UI shows under AWS.
func TestListFindings_ProviderReachesTheFilter(t *testing.T) {
	got := recordingFindings{got: new(finding.Filter)}
	h := NewHandler(fakeAssets{}, got, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	resp := rpc(t, h, toolCall(t, "list_findings", map[string]any{"provider": "github"}))
	require.Nil(t, resp.Error)
	assert.Equal(t, "github", got.got.Provider)

	resp = rpc(t, h, toolCall(t, "list_findings", map[string]any{"provider": "mars"}))
	require.NotNil(t, resp.Error)
	assert.Equal(t, codeInvalidParams, resp.Error.Code)
}

// list_findings opens the same exact sets the UI links do: a queue cluster's
// finding ids, and one check's live evidence as get_compliance counts it.
func TestListFindings_ExactIDsAndLiveCheck(t *testing.T) {
	got := recordingFindings{got: new(finding.Filter)}
	h := NewHandler(fakeAssets{}, got, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	resp := rpc(t, h, toolCall(t, "list_findings", map[string]any{"ids": "f1,f2"}))
	require.Nil(t, resp.Error)
	assert.Equal(t, []string{"f1", "f2"}, got.got.IDIn)

	resp = rpc(t, h, toolCall(t, "list_findings", map[string]any{"check_id": "aws-sg-open", "live_only": true}))
	require.Nil(t, resp.Error)
	assert.True(t, got.got.LiveOnly)
	assert.Equal(t, "aws-sg-open", got.got.CheckID)

	resp = rpc(t, h, toolCall(t, "list_findings", map[string]any{"live_only": true}))
	require.NotNil(t, resp.Error, "live evidence is defined per check")
}
