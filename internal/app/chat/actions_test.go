package chat

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/findingctx"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/llm"
	"github.com/vulngraph/vulngraph/internal/llm/toolloop"
	"github.com/vulngraph/vulngraph/pkg/sse"
)

type actionDeps struct{ fakeDeps }

func (actionDeps) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	if id == "missing" {
		return asset.Asset{}, errors.New("missing")
	}
	return asset.Asset{ID: id, Name: "Test asset"}, nil
}

func TestActionCollectorDeduplicatesAndCaps(t *testing.T) {
	var actions []Action
	c := newActionCollector(func(a Action) { actions = append(actions, a) })
	for i := 0; i < 10; i++ {
		step := toolloop.Step{Call: llm.ToolCall{Name: "get_asset", Input: []byte(`{"id":"asset"}`)}, Result: fmt.Sprintf(`{"id":"asset-%d","name":"asset"}`, i)}
		c.observe(step)
		c.observe(step)
	}
	require.Len(t, actions, maxActions)
}

func TestActionUsesResolvedIdentifierAndBlastStanding(t *testing.T) {
	step := toolloop.Step{Call: llm.ToolCall{Name: "investigate_resource", Input: []byte(`{"identifier":"a name"}`)}, Result: `{"asset":{"ID":"asset/one","Name":"Example"},"blast_radius_known":true}`}
	a, ok := actionFromTool(step)
	require.True(t, ok)
	require.Equal(t, "/investigate/assets/asset%2Fone#blast-radius", a.Path)
	require.Equal(t, "Example", a.Label)
}

func TestCypherToolFailureEmitsNoAction(t *testing.T) {
	client := &fakeLLM{turns: []fakeTurn{
		{resp: &llm.Response{StopReason: llm.StopToolUse, ToolCalls: []llm.ToolCall{{ID: "call", Name: "run_cypher", Input: []byte(`{"query":"MATCH (n) RETURN n LIMIT 1"}`)}}}},
		{resp: &llm.Response{StopReason: llm.StopEnd}},
	}}
	deps := fakeDeps{}
	svc := NewService(client, deps, deps, deps).WithCypher(rejectingCypher{})
	rec := httptest.NewRecorder()
	NewHandler(svc).Stream(rec, httptest.NewRequest(http.MethodPost, "/api/chat", strings.NewReader(oneQuestion)))
	require.NotContains(t, rec.Body.String(), "event: action")
}
func (actionDeps) List(context.Context, finding.Filter) ([]finding.Finding, error) {
	return []finding.Finding{{ID: "finding-1", Title: "Test finding"}}, nil
}

type actionFindingContext struct{}

func (actionFindingContext) Context(_ context.Context, id string) (findingctx.FindingContext, error) {
	return findingctx.FindingContext{ContextPack: respond.ContextPack{Finding: finding.Finding{ID: id, Title: "Test finding"}}}, nil
}

func TestActionEventsFromSuccessfulTools(t *testing.T) {
	tests := []struct {
		name, input, want string
		absent            bool
	}{
		{"run_cypher", `{"query":"MATCH (n) RETURN n LIMIT 1"}`, `"kind":"graph_query"`, false},
		{"get_asset", `{"id":"asset-1"}`, `"path":"/investigate/assets/asset-1"`, false},
		{"get_finding_context", `{"finding_id":"finding-1"}`, `"path":"/investigate/findings/finding-1"`, false},
		{"list_findings", `{"severity":"high","resource_id":"asset-1"}`, `"ids":"finding-1"`, false},
		{"get_compliance", `{}`, `"kind":"compliance"`, false},
		{"get_asset", `{"id":"missing"}`, "", true},
		{"run_cypher", `{"query":"MATCH (n) DETACH DELETE n"}`, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name+tt.input, func(t *testing.T) {
			client := &fakeLLM{turns: []fakeTurn{
				{resp: &llm.Response{StopReason: llm.StopToolUse, ToolCalls: []llm.ToolCall{{ID: "call", Name: tt.name, Input: []byte(tt.input)}}}},
				{deltas: []string{"done"}, resp: &llm.Response{Text: "done", StopReason: llm.StopEnd}},
			}}
			deps := actionDeps{}
			svc := NewService(client, deps, deps, deps).WithCypher(deps).WithFindingContext(actionFindingContext{})
			rec := httptest.NewRecorder()
			NewHandler(svc).Stream(rec, httptest.NewRequest(http.MethodPost, "/api/chat", strings.NewReader(oneQuestion)))
			require.Equal(t, http.StatusOK, rec.Code)
			if tt.absent {
				require.NotContains(t, rec.Body.String(), "event: action")
			} else {
				require.Contains(t, rec.Body.String(), "event: action\ndata: ")
				require.Contains(t, rec.Body.String(), tt.want)
			}
			require.Contains(t, rec.Body.String(), `"type":"done"`)
		})
	}
}

func TestActionDoesNotStartStreamBeforeIterationError(t *testing.T) {
	newClient := func() *fakeLLM {
		return &fakeLLM{turns: []fakeTurn{
			{resp: &llm.Response{StopReason: llm.StopToolUse, ToolCalls: []llm.ToolCall{{ID: "call", Name: "get_asset", Input: []byte(`{"id":"asset-1"}`)}}}},
			{err: llm.ErrBudgetExceeded},
		}}
	}
	deps := actionDeps{}
	rec := httptest.NewRecorder()
	out := sse.NewWriter(rec)
	svc := NewService(newClient(), deps, deps, deps)
	err := svc.StreamWithActions(context.Background(), []Message{{Role: "user", Content: "hi"}}, "", out.Text, func(a Action) { out.Event("action", a) })
	require.ErrorIs(t, err, llm.ErrBudgetExceeded)
	require.False(t, out.Started())
	require.NotContains(t, rec.Body.String(), "event: action")

	rec = httptest.NewRecorder()
	NewHandler(NewService(newClient(), deps, deps, deps)).Stream(rec, httptest.NewRequest(http.MethodPost, "/api/chat", strings.NewReader(oneQuestion)))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), "event: tool_start")
	require.Contains(t, rec.Body.String(), `"type":"error"`)
	require.NotContains(t, rec.Body.String(), "event: action")
}

func TestDispositionDraftEvents(t *testing.T) {
	tests := []struct {
		name, input string
		fail        bool
		want        bool
	}{
		{"suppress", `{"kind":"suppress","reason":"test","finding_id":"f-1"}`, false, true},
		{"risk", `{"kind":"accept_risk","reason":"test","finding_ids":["f-1"],"cluster_key":"c","action_class":"modify","plan_digest":"digest"}`, false, true},
		{"exception", `{"kind":"compliance_exception","reason":"test","control_id":"c","check_id":"k","resource_id":"r"}`, false, true},
		{"missing field", `{"kind":"suppress","reason":"test"}`, false, false},
		{"invalid days", `{"kind":"suppress","reason":"test","finding_id":"f-1","days":0}`, false, false},
		{"failed turn", `{"kind":"suppress","reason":"test","finding_id":"f-1"}`, true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			second := fakeTurn{deltas: []string{"review this"}, resp: &llm.Response{StopReason: llm.StopEnd}}
			if tc.fail {
				second = fakeTurn{err: llm.ErrBudgetExceeded}
			}
			client := &fakeLLM{turns: []fakeTurn{{resp: &llm.Response{StopReason: llm.StopToolUse, ToolCalls: []llm.ToolCall{{ID: "call", Name: "draft_disposition", Input: []byte(tc.input)}}}}, second}}
			deps := fakeDeps{}
			rec := httptest.NewRecorder()
			NewHandler(NewService(client, deps, deps, deps)).Stream(rec, httptest.NewRequest(http.MethodPost, "/api/chat", strings.NewReader(oneQuestion)))
			if tc.want {
				require.Contains(t, rec.Body.String(), "event: disposition\ndata: ")
				require.Contains(t, rec.Body.String(), `"days":30`)
				require.Contains(t, rec.Body.String(), `"type":"done"`)
			} else {
				require.NotContains(t, rec.Body.String(), "event: disposition")
			}
			if tc.fail {
				require.Equal(t, http.StatusOK, rec.Code)
				require.Contains(t, rec.Body.String(), `"type":"error"`)
			}
		})
	}
}

func TestDispositionNotEmittedOnTruncatedTurn(t *testing.T) {
	client := &fakeLLM{turns: []fakeTurn{
		{resp: &llm.Response{StopReason: llm.StopToolUse, ToolCalls: []llm.ToolCall{{ID: "call", Name: "draft_disposition", Input: []byte(`{"kind":"suppress","reason":"example","finding_id":"f-1"}`)}}}},
		{deltas: []string{"partial"}, resp: &llm.Response{StopReason: llm.StopMaxTokens}},
	}}
	deps := fakeDeps{}
	rec := httptest.NewRecorder()
	NewHandler(NewService(client, deps, deps, deps)).Stream(rec, httptest.NewRequest(http.MethodPost, "/api/chat", strings.NewReader(oneQuestion)))
	require.NotContains(t, rec.Body.String(), "event: disposition")
	require.Contains(t, rec.Body.String(), "cut off")
}
