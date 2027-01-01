package chat

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/vulngraph/vulngraph/internal/llm/toolloop"
)

const maxActions = 6

type actionCollector struct {
	emit func(Action)
	seen map[string]bool
}

func newActionCollector(emit func(Action)) *actionCollector {
	return &actionCollector{emit: emit, seen: make(map[string]bool)}
}

func (c *actionCollector) observe(step toolloop.Step) {
	if c.emit == nil || step.IsError || len(c.seen) >= maxActions {
		return
	}
	a, ok := actionFromTool(step)
	if !ok {
		return
	}
	// Params distinguish different result sets for the same findings route.
	key, _ := json.Marshal([]any{a.Kind, a.Path, a.Query, a.Params})
	if c.seen[string(key)] {
		return
	}
	c.seen[string(key)] = true
	c.emit(a)
}

func actionFromTool(step toolloop.Step) (Action, bool) {
	input := map[string]any{}
	if len(strings.TrimSpace(string(step.Call.Input))) > 0 {
		if json.Unmarshal(step.Call.Input, &input) != nil {
			return Action{}, false
		}
	}
	var result map[string]any
	if step.Call.Name == "list_findings" {
		var rows []struct {
			ID string `json:"id"`
		}
		if json.Unmarshal([]byte(step.Result), &rows) != nil || len(rows) == 0 {
			return Action{}, false
		}
		ids := make([]string, 0, len(rows))
		for _, row := range rows {
			if row.ID == "" || strings.Contains(row.ID, ",") {
				return Action{}, false
			}
			ids = append(ids, row.ID)
		}
		return Action{Kind: "findings_filter", Label: fmt.Sprintf("Open Findings (%d)", len(rows)), Path: "/investigate/findings", Params: map[string]string{"view": "all", "ids": strings.Join(ids, ",")}}, true
	}
	switch step.Call.Name {
	case "get_review_queue":
		return Action{Kind: "review_queue", Label: "Open Decisions", Path: "/decisions"}, true
	case "list_drift_events":
		return Action{Kind: "drift", Label: "Open Drift", Path: "/investigate/drift"}, true
	}
	if json.Unmarshal([]byte(step.Result), &result) != nil {
		return Action{}, false
	}
	str := func(m map[string]any, keys ...string) string {
		for _, key := range keys {
			if s, ok := m[key].(string); ok && s != "" {
				return s
			}
		}
		return ""
	}
	switch step.Call.Name {
	case "run_cypher":
		query := str(input, "query")
		if query == "" {
			return Action{}, false
		}
		nodes, _ := result["nodes"].([]any)
		edges, _ := result["edges"].([]any)
		rows, _ := result["rows"].([]any)
		columns, _ := result["columns"].([]any)
		label := fmt.Sprintf("Open in Graph (%d nodes · %d edges)", len(nodes), len(edges))
		if len(nodes) == 0 && (len(rows) > 0 || len(columns) > 0) {
			label = fmt.Sprintf("Open in Graph (%d rows)", len(rows))
		}
		return Action{Kind: "graph_query", Label: label, Path: "/investigate/graph", Query: query}, true
	case "get_finding_context":
		id := str(result, "id")
		if id == "" {
			return Action{}, false
		}
		label := str(result, "title", "check_id", "id")
		return Action{Kind: "finding", Label: label, Path: "/investigate/findings/" + url.PathEscape(id)}, true
	case "get_asset", "investigate_resource":
		obj := result
		if step.Call.Name == "investigate_resource" {
			obj, _ = result["asset"].(map[string]any)
		}
		id := str(obj, "id", "ID")
		if id == "" {
			return Action{}, false
		}
		label := str(obj, "name", "Name", "id", "ID")
		path := "/investigate/assets/" + url.PathEscape(id)
		if result["blast_radius_known"] == true {
			path += "#blast-radius"
		}
		return Action{Kind: "asset", Label: label, Path: path}, true
	case "get_compliance":
		return Action{Kind: "compliance", Label: "Open Posture & Compliance", Path: "/compliance"}, true
	}
	return Action{}, false
}
