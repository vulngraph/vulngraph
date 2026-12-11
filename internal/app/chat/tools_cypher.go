package chat

import (
	"encoding/json"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/cypherlint"
	"github.com/vulngraph/vulngraph/internal/llm"
)

// validateCypherTool checks a query against the read-only guard and the graph
// schema without running it.
var validateCypherTool = llm.Tool{
	Name: "validate_cypher",
	Description: "Check a Cypher query before run_cypher, without running it: unknown labels, relationships and properties, " +
		"relationships that are not loaded or used against their direction, an unescaped `Group`, and flags compared to true/false. " +
		"Returns {ok, errors:[{line, col, code, message, hint}]}; ok means no problem was found, not that rows exist.",
	InputSchema: toolSchema{
		Properties: map[string]any{
			"query": map[string]any{"type": "string", "description": "Ladybug Cypher query to check."},
		},
		Required: []string{"query"},
	}.object(),
}

func (s *Service) toolValidateCypher(inputJSON string) (string, bool) {
	var in struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal([]byte(inputJSON), &in); err != nil {
		return fmt.Sprintf("invalid input: %v", err), true
	}
	if in.Query == "" {
		return "query is required", true
	}
	res := cypherlint.Validate(in.Query)
	type issue struct {
		Line    int    `json:"line"`
		Col     int    `json:"col"`
		Code    string `json:"code"`
		Message string `json:"message"`
		Hint    string `json:"hint,omitempty"`
	}
	issues := make([]issue, 0, len(res.Errors))
	for _, is := range res.Errors {
		issues = append(issues, issue{is.Line, is.Col, is.Code, is.Message, is.Hint})
	}
	out, _ := json.Marshal(map[string]any{"ok": res.OK, "errors": issues})
	return string(out), false
}

// cypherErrorText is run_cypher's error for the model: the error, plus the
// schema linter's hints for the query so the next attempt can fix it.
func cypherErrorText(query string, err error) string {
	msg := fmt.Sprintf("cypher error: %v", err)
	if s := cypherlint.Summary(cypherlint.Lint(query)); s != "" {
		msg += "\nSchema check: " + s
	}
	return msg
}
