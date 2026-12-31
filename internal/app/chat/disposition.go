package chat

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/llm"
)

// Disposition is an unexecuted proposal for a signed-in person to review.
type Disposition struct {
	Kind        string   `json:"kind"`
	Reason      string   `json:"reason"`
	Days        int      `json:"days"`
	FindingID   string   `json:"finding_id,omitempty"`
	FindingIDs  []string `json:"finding_ids,omitempty"`
	ClusterKey  string   `json:"cluster_key,omitempty"`
	ActionClass string   `json:"action_class,omitempty"`
	PlanDigest  string   `json:"plan_digest,omitempty"`
	ControlID   string   `json:"control_id,omitempty"`
	CheckID     string   `json:"check_id,omitempty"`
	ResourceID  string   `json:"resource_id,omitempty"`
	Title       string   `json:"title,omitempty"`
}

func dispositionTool() llm.Tool {
	properties := map[string]any{}
	for _, key := range []string{"reason", "finding_id", "cluster_key", "action_class", "plan_digest", "control_id", "check_id", "resource_id", "title"} {
		properties[key] = map[string]any{"type": "string"}
	}
	properties["kind"] = map[string]any{"type": "string", "enum": []string{"suppress", "accept_risk", "compliance_exception"}}
	properties["finding_ids"] = map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	properties["days"] = map[string]any{"type": "integer", "minimum": 1, "maximum": 90, "default": 30}
	return llm.Tool{Name: "draft_disposition", Description: "Prepare an editable proposal only; a signed-in admin must confirm it. This tool makes no changes.", InputSchema: toolSchema{Properties: properties, Required: []string{"kind", "reason"}}.object()}
}

func draftDisposition(input string) (string, bool) {
	var d Disposition
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(input), &raw); err != nil || raw == nil {
		return "invalid input", true
	}
	if err := json.Unmarshal([]byte(input), &d); err != nil {
		return "invalid input", true
	}
	if _, exists := raw["days"]; !exists {
		d.Days = 30
	}
	if d.Days < 1 || d.Days > 90 {
		return "days must be between 1 and 90", true
	}
	present := func(values ...string) bool {
		for _, v := range values {
			if strings.TrimSpace(v) == "" {
				return false
			}
		}
		return true
	}
	if !present(d.Reason) {
		return "reason is required", true
	}
	switch d.Kind {
	case "suppress":
		if !present(d.FindingID) {
			return "finding_id is required", true
		}
	case "accept_risk":
		if len(d.FindingIDs) == 0 || !present(d.FindingIDs...) || !present(d.ClusterKey, d.ActionClass, d.PlanDigest) {
			return "finding_ids, cluster_key, action_class and plan_digest are required", true
		}
	case "compliance_exception":
		if !present(d.ControlID, d.CheckID, d.ResourceID) {
			return "control_id, check_id and resource_id are required", true
		}
	default:
		return "invalid kind", true
	}
	out, err := json.Marshal(d)
	if err != nil {
		return fmt.Sprintf("invalid draft: %v", err), true
	}
	return string(out), false
}
