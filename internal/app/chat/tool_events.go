package chat

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	"github.com/vulngraph/vulngraph/internal/llm"
	"github.com/vulngraph/vulngraph/internal/llm/toolloop"
)

// compactMetadata removes control characters and bounds text without splitting UTF-8.
func compactMetadata(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if unicode.Is(unicode.Cf, r) {
			continue
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			r = ' '
		}
		if b.Len()+len(string(r)) > 120 {
			break
		}
		b.WriteRune(r)
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func toolStartEvent(call llm.ToolCall) ToolEvent {
	e := ToolEvent{ID: compactMetadata(call.ID), Name: compactMetadata(call.Name)}
	var input map[string]json.RawMessage
	if json.Unmarshal(call.Input, &input) != nil {
		return e
	}
	key := map[string]string{
		"investigate_resource": "identifier", "get_asset": "id", "get_finding_context": "finding_id",
		"get_finding_belief": "finding_id", "search_assets": "query", "draft_disposition": "kind",
		"run_cypher": "query", "search_knowledge": "text", "list_notes": "subject_id",
	}[call.Name]
	var target string
	if key != "" && json.Unmarshal(input[key], &target) == nil {
		if call.Name == "run_cypher" {
			target = strings.SplitN(target, "\n", 2)[0]
		}
		e.Target = compactMetadata(target)
	}
	return e
}

func toolDoneEvent(step toolloop.Step) ToolEvent {
	e := toolStartEvent(step.Call)
	ok := !step.IsError
	e.OK, e.DurationMS = &ok, step.Duration.Milliseconds()
	if !ok {
		e.Summary = "error"
		return e
	}
	e.Summary = "complete"
	var rows []json.RawMessage
	if step.Call.Name == "list_findings" && json.Unmarshal([]byte(step.Result), &rows) == nil {
		e.Summary = fmt.Sprintf("%d findings", len(rows))
		return e
	}
	if step.Call.Name == "run_cypher" {
		var graph struct {
			Nodes []json.RawMessage `json:"nodes"`
			Edges []json.RawMessage `json:"edges"`
			Rows  []json.RawMessage `json:"rows"`
		}
		if json.Unmarshal([]byte(step.Result), &graph) == nil {
			if len(graph.Nodes) == 0 && len(graph.Rows) > 0 {
				e.Summary = fmt.Sprintf("%d rows", len(graph.Rows))
			} else {
				e.Summary = fmt.Sprintf("%d nodes · %d edges", len(graph.Nodes), len(graph.Edges))
			}
		}
		return e
	}
	if key, ok := map[string]struct{ field, label string }{
		"get_review_queue":  {"items", "clusters"},
		"list_drift_events": {"events", "events"},
		"list_notes":        {"notes", "notes"},
		"search_knowledge":  {"claims", "claims"},
	}[step.Call.Name]; ok {
		var object map[string]json.RawMessage
		if json.Unmarshal([]byte(step.Result), &object) == nil && json.Unmarshal(object[key.field], &rows) == nil {
			e.Summary = fmt.Sprintf("%d %s", len(rows), key.label)
		}
	}
	return e
}
