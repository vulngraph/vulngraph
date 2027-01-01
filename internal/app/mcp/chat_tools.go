package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/llm"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Chat uses only these read-only tools, with the same scoping and validation as MCP.
var chatReadTools = []string{"get_review_queue", "get_finding_belief", "list_notes", "search_knowledge", "list_drift_events"}

// ChatReadTools returns the tools available to this caller, preserving MCP's account restrictions.
func (h *Handler) ChatReadTools(ctx context.Context) []llm.Tool {
	var out []llm.Tool
	for _, name := range chatReadTools {
		t, ok := h.tools[name]
		if !ok || t.Annotations != annRead || inventoryKeyOnly(ctx) || toolRefusal(ctx, name) != "" {
			continue
		}
		out = append(out, llm.Tool{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema})
	}
	return out
}

// ChatRead executes only the selected tools, rechecking restrictions at call time.
func (h *Handler) ChatRead(ctx context.Context, name string, input json.RawMessage) (string, string, bool) {
	allowed := false
	for _, t := range h.ChatReadTools(ctx) {
		allowed = allowed || t.Name == name
	}
	if !allowed {
		return "tool unavailable for this caller", "", true
	}
	t := h.tools[name]
	args := map[string]any{}
	if len(bytes.TrimSpace(input)) > 0 {
		if err := json.Unmarshal(input, &args); err != nil {
			return "invalid tool input", "", true
		}
		if args == nil {
			args = map[string]any{}
		}
	}
	if err := checkArgs(t, args); err != nil {
		return fmt.Sprintf("invalid tool input: %v", err), "", true
	}
	if err := h.checkLimit(ctx, t); err != nil {
		return "tool rate limit reached", "", true
	}
	result, err := t.handler(ctx, args)
	if err != nil {
		if errors.Is(err, errInvalidParams) {
			return err.Error(), "", true
		}
		log.FromContext(ctx).Warn().Err(err).Str("tool", name).Msg("chat read failed")
		return "tool execution failed", "", true
	}
	payload, err := json.Marshal(result)
	if err != nil {
		return "tool result could not be encoded", "", true
	}
	text, notice := capResult(payload, shapeOf(t, args))
	return text, notice, false
}
