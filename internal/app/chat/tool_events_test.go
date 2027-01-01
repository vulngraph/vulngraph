package chat

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/llm"
	"github.com/vulngraph/vulngraph/internal/llm/toolloop"
	"github.com/vulngraph/vulngraph/pkg/promptfence"
)

type eventTriage struct{}

func (eventTriage) ChatReadTools(context.Context) []llm.Tool {
	return []llm.Tool{{Name: "list_drift_events", InputSchema: map[string]any{"type": "object"}}}
}

type allTriage struct{}

func (allTriage) ChatReadTools(context.Context) []llm.Tool {
	var tools []llm.Tool
	for _, name := range []string{"get_review_queue", "get_finding_belief", "list_notes", "search_knowledge", "list_drift_events"} {
		tools = append(tools, llm.Tool{Name: name})
	}
	return tools
}
func (allTriage) ChatRead(_ context.Context, name string, _ json.RawMessage) (string, string, bool) {
	return `{"source":"untrusted","tool":"` + name + `"}`, "", false
}

func TestTriageToolsAreReadOnlyAndFenced(t *testing.T) {
	for _, name := range []string{"get_review_queue", "get_finding_belief", "list_notes", "search_knowledge", "list_drift_events"} {
		t.Run(name, func(t *testing.T) {
			require.True(t, readOnlyTools[name])
			client := &fakeLLM{turns: []fakeTurn{
				toolTurn(llm.ToolCall{ID: "c", Name: name, Input: []byte(`{}`)}),
				{deltas: []string{"done"}, resp: &llm.Response{StopReason: llm.StopEnd}},
			}}
			svc := NewService(client, fakeDeps{}, fakeDeps{}, fakeDeps{}).WithTriageReader(allTriage{})
			_, err := streamTurns(t, svc, "")
			require.NoError(t, err)
			result := client.reqs[1].Messages[2].ToolResults[0]
			require.False(t, result.IsError)
			require.True(t, strings.HasPrefix(result.Content, promptfence.Open))
			require.True(t, strings.HasSuffix(result.Content, promptfence.Close))
		})
	}
}

func TestTriageActions(t *testing.T) {
	for name, path := range map[string]string{"get_review_queue": "/decisions", "list_drift_events": "/investigate/drift"} {
		a, ok := actionFromTool(toolloop.Step{Call: llm.ToolCall{Name: name, Input: []byte(`{}`)}, Result: `{"response_truncated":{}}`, Notice: "[truncated: notice]"})
		require.True(t, ok)
		require.Equal(t, path, a.Path)
		a, ok = actionFromTool(toolloop.Step{Call: llm.ToolCall{Name: name}, Result: `{}`})
		require.True(t, ok)
		require.Equal(t, path, a.Path)
	}
}
func (eventTriage) ChatRead(context.Context, string, json.RawMessage) (string, string, bool) {
	time.Sleep(3 * time.Millisecond)
	return `{"events":[{"name":"untrusted output must not become a summary"}]}`, "", false
}

func TestToolActivitySSE(t *testing.T) {
	client := &fakeLLM{turns: []fakeTurn{
		toolTurn(llm.ToolCall{ID: "one", Name: "list_drift_events", Input: []byte(`{}`)}),
		{deltas: []string{"done"}, resp: &llm.Response{Text: "done", StopReason: llm.StopEnd}},
	}}
	svc := NewService(client, fakeDeps{}, fakeDeps{}, fakeDeps{}).WithTriageReader(eventTriage{})
	rec := httptest.NewRecorder()
	NewHandler(svc).Stream(rec, httptest.NewRequest(http.MethodPost, "/api/chat", strings.NewReader(oneQuestion)))
	body := rec.Body.String()
	require.Contains(t, body, "event: tool_start")
	require.Contains(t, body, "event: tool_done")
	require.Less(t, strings.Index(body, "event: tool_start"), strings.Index(body, "event: tool_done"))
	require.Contains(t, body, `"ok":true`)
	require.Regexp(t, `"duration_ms":[1-9][0-9]*`, body)
	require.NotContains(t, body, "untrusted output")
}

func TestToolEventSanitizesAndUsesCountsNotOutput(t *testing.T) {
	call := llm.ToolCall{ID: "one", Name: "search_assets", Input: []byte(`{"query":"` + strings.Repeat("é", 100) + `\nother"}`)}
	start := toolStartEvent(call)
	require.LessOrEqual(t, len(start.Target), 120)
	require.NotContains(t, start.Target, "\n")
	start = toolStartEvent(llm.ToolCall{Name: "search_assets", Input: []byte(`{"query":"a\nb\t\u202ec"}`)})
	require.Equal(t, "a b c", start.Target)
	step := toolloop.Step{Call: call, Result: `{"title":"` + strings.Repeat("untrusted", 30) + `"}`, Duration: 42 * time.Millisecond}
	done := toolDoneEvent(step)
	require.Equal(t, int64(42), done.DurationMS)
	require.True(t, *done.OK)
	require.Equal(t, "complete", done.Summary)
	step.IsError = true
	require.Equal(t, "error", toolDoneEvent(step).Summary)
	require.False(t, *toolDoneEvent(step).OK)
	step = toolloop.Step{Call: llm.ToolCall{Name: "run_cypher"}, Result: `{"nodes":[{"name":"malicious"}],"edges":[{},{}]}`}
	require.Equal(t, "1 nodes · 2 edges", toolDoneEvent(step).Summary)
	step = toolloop.Step{Call: llm.ToolCall{Name: "list_drift_events"}, Result: `{"events":[{"name":"untrusted"}]}`}
	require.Equal(t, "1 events", toolDoneEvent(step).Summary)
}

type cappedTriage struct{}

func (cappedTriage) ChatReadTools(context.Context) []llm.Tool {
	return []llm.Tool{{Name: "list_drift_events"}, {Name: "get_review_queue"}}
}
func (cappedTriage) ChatRead(_ context.Context, name string, _ json.RawMessage) (string, string, bool) {
	if name == "get_review_queue" {
		return `{"items":[{},{}],"response_truncated":{}}`, "[truncated: trusted notice]", false
	}
	return `{"events":[{}],"response_truncated":{}}`, "[truncated: trusted notice]", false
}
func TestCappedToolNoticeOutsideFenceAndCounts(t *testing.T) {
	for _, tc := range []struct{ name, summary string }{{"list_drift_events", "1 events"}, {"get_review_queue", "2 clusters"}} {
		t.Run(tc.name, func(t *testing.T) {
			client := &fakeLLM{turns: []fakeTurn{toolTurn(llm.ToolCall{ID: "one", Name: tc.name, Input: []byte(`{}`)}), {deltas: []string{"done"}, resp: &llm.Response{StopReason: llm.StopEnd}}}}
			svc := NewService(client, fakeDeps{}, fakeDeps{}, fakeDeps{}).WithTriageReader(cappedTriage{})
			rec := httptest.NewRecorder()
			NewHandler(svc).Stream(rec, httptest.NewRequest(http.MethodPost, "/api/chat", strings.NewReader(oneQuestion)))
			require.Contains(t, rec.Body.String(), tc.summary)
			result := client.reqs[1].Messages[2].ToolResults[0].Content
			require.Contains(t, result, promptfence.Close+"\n[truncated: trusted notice]")
		})
	}
}
