package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/cypher"
	"github.com/vulngraph/vulngraph/internal/cypherlint"
	"github.com/vulngraph/vulngraph/internal/graphquery"
)

const toolValidateCypher = "validate_cypher"

// errCypherReadOnly is run_cypher's refusal of a query the read-only guard
// rejects: the caller's mistake, answered as invalid params.
var errCypherReadOnly = errors.New("only single read-only queries are permitted")

// validateIssue is one validate_cypher finding on the wire.
type validateIssue struct {
	Pos     int    `json:"pos"`
	Line    int    `json:"line"`
	Col     int    `json:"col"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

// registerValidateCypher adds validate_cypher. It never runs the query, so it
// needs no graph engine and spends no Cypher budget.
func (h *Handler) registerValidateCypher() {
	h.register(tool{
		Name:        toolValidateCypher,
		Annotations: annRead,
		Description: "Check a Cypher query before run_cypher, without running it: the read-only guard plus a schema check " +
			"for unknown labels, relationships and properties, relationships that are not loaded, a relationship used against " +
			"its direction, an unescaped `Group`, the package labels Cypher cannot query, and flags compared to true/false. " +
			"Returns {ok, errors:[{pos, line, col, code, message, hint}]}. ok means no problem was found, not that rows exist.",
		InputSchema: objSchema(map[string]any{
			"query": strProp("Cypher query to check"),
		}, "query"),
		handler: func(_ context.Context, args map[string]any) (any, error) {
			q, _ := args["query"].(string)
			if q == "" {
				return nil, fmt.Errorf("%w: query is required", errInvalidParams)
			}
			if msg := cypher.LengthRefusal(q); msg != "" {
				return nil, fmt.Errorf("%w: %s", errInvalidParams, msg)
			}
			res := cypherlint.Validate(q)
			issues := make([]validateIssue, 0, len(res.Errors))
			for _, is := range res.Errors {
				issues = append(issues, validateIssue(is))
			}
			return map[string]any{"ok": res.OK, "errors": issues}, nil
		},
	})
}

// registerRunCypher adds run_cypher over the graph engine. A query is the
// caller's text or a worked example's, chosen by example_id with its params
// bound as literals; either way it passes the same read-only guard.
func (h *Handler) registerRunCypher(runner GraphCypher) {
	h.register(tool{
		Name:        "run_cypher",
		Annotations: annRead,
		Description: runCypherDescription(),
		InputSchema: objSchema(map[string]any{
			"query":      strProp("Cypher query (read-only; CREATE/MERGE/SET/DELETE rejected); omit it when passing example_id"),
			"example_id": strProp("run this worked example from list_graph_examples instead of a query"),
			"params": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"},
				"description": "with example_id: a value for each of the example's params, e.g. {\"id\": \"arn:aws:iam::123456789012:role/app\"}"},
			"max_nodes": intProp("max nodes to return (default 500, max 2000)"),
			"max_edges": intProp("max edges to return (default 2000, max 5000)"),
		}),
		limit: limitCypher,
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			q, err := h.cypherText(args)
			if err != nil {
				return nil, fmt.Errorf("run_cypher: %w", err)
			}
			// The error mapping reads the query for its schema hints.
			args["query"] = q
			// The parser's length cap, before the guard lexes the text.
			if msg := cypher.LengthRefusal(q); msg != "" {
				return nil, fmt.Errorf("run_cypher: %w: %s", errInvalidParams, msg)
			}
			if !graphquery.IsReadOnly(q) {
				return nil, errCypherReadOnly
			}
			if msg := unsuppliedParams(q); msg != "" {
				return nil, fmt.Errorf("run_cypher: %w: %s", errInvalidParams, msg)
			}
			reqNodes, err := optionalInt(args, "max_nodes")
			if err != nil {
				return nil, fmt.Errorf("run_cypher: %w", err)
			}
			reqEdges, err := optionalInt(args, "max_edges")
			if err != nil {
				return nil, fmt.Errorf("run_cypher: %w", err)
			}
			maxNodes, maxEdges := explore.CypherCaps(reqNodes, reqEdges)
			res, err := runner.RunCypher(ctx, q, maxNodes, maxEdges)
			if err != nil {
				return nil, err
			}
			out := map[string]any{
				"nodes":     res.Nodes,
				"edges":     res.Edges,
				"truncated": res.Truncated,
				"count":     map[string]int{"nodes": len(res.Nodes), "edges": len(res.Edges)},
			}
			// Scalar/aggregate results (count/sum/…) — surface so the model can
			// answer "how many …?" instead of seeing an empty node set.
			if len(res.Rows) > 0 {
				out["columns"] = res.Columns
				out["rows"] = res.Rows
			}
			if len(res.Nodes) == 0 && len(res.Rows) == 0 {
				// An empty result the schema can explain says so: a relationship
				// asked for that is declared for other endpoints too.
				if hints := cypherlint.EmptyResultHints(q); len(hints) > 0 {
					out["empty_result_hints"] = hints
				}
			}
			if id, _ := args["example_id"].(string); id != "" {
				out["example_id"], out["cypher"] = id, q
			}
			return out, nil
		},
	})
}

// cypherText is the query a run_cypher call runs: its query, or the Cypher of
// its example_id with params bound. Exactly one of the two is given.
func (h *Handler) cypherText(args map[string]any) (string, error) {
	q, _ := args["query"].(string)
	id, _ := args["example_id"].(string)
	params, err := stringMap(args, "params")
	if err != nil {
		return "", err
	}
	switch {
	case q != "" && id != "":
		return "", fmt.Errorf("%w: pass query or example_id, not both", errInvalidParams)
	case q != "":
		if params != nil {
			return "", fmt.Errorf("%w: params go with example_id; write values into your own query as literals", errInvalidParams)
		}
		return q, nil
	case id == "":
		return "", fmt.Errorf("%w: query is required (or example_id, an id from list_graph_examples)", errInvalidParams)
	}
	ex, ok := h.exampleByID(id)
	if !ok {
		return "", fmt.Errorf("%w: unknown example_id %q; list_graph_examples lists them (text matches every word of its argument)", errInvalidParams, id)
	}
	bound, err := graphquery.BindParams(ex.Cypher, ex.Params, params)
	if err != nil {
		return "", fmt.Errorf("%w: example %s: %s", errInvalidParams, id, err.Error())
	}
	return bound, nil
}

// stringMap reads an optional object argument whose values are strings: nil
// when absent, invalid params when it is not such an object.
func stringMap(args map[string]any, key string) (map[string]string, error) {
	raw, present := args[key]
	if !present || raw == nil {
		return nil, nil
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: %s must be an object of string values", errInvalidParams, key)
	}
	out := make(map[string]string, len(obj))
	for k, v := range obj {
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("%w: %s.%s must be a string", errInvalidParams, key, k)
		}
		out[k] = s
	}
	return out, nil
}

// unsuppliedParams names the parameters a run_cypher query references. The
// tool takes no parameter values, so each one is missing, and the engine would
// fail the query with an internal error ("tool execution failed"); a named
// query copied with its $id is the usual case. Empty when the query references
// none, or does not lex (the engine then reports that).
func unsuppliedParams(q string) string {
	names, err := cypher.Parameters(q)
	if err != nil || len(names) == 0 {
		return ""
	}
	refs := make([]string, len(names))
	for i, n := range names {
		refs[i] = "$" + n
	}
	return fmt.Sprintf("the query references %s, but run_cypher takes no parameter values, so %s missing; "+
		"write each value into the query as a literal (for example {id: 'the-id'} in place of {id: $id})",
		strings.Join(refs, ", "), countWord(len(refs), "it is", "they are"))
}

func countWord(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// cypherRPCError maps a Cypher tool's error to what the caller can act on: a
// query the guard or the engine refused is invalid params, with the refusal's
// reason and the schema linter's hints for that query; a timeout says so and
// what to change. It returns nil for any other error, which stays the generic
// failure so engine internals do not leak.
func cypherRPCError(err error, args map[string]any) *rpcError {
	q, _ := args["query"].(string)
	withHints := func(msg string) string {
		if s := cypherlint.Summary(cypherlint.Lint(q)); s != "" {
			msg += ". Schema check: " + s
		}
		return msg
	}
	var rej *explore.QueryRejection
	var lim *explore.QueryResourceLimit
	switch {
	case errors.As(err, &lim):
		return &rpcError{Code: codeInternal, Message: "query exceeded a resource limit: " + lim.Reason +
			" Add a LIMIT, anchor the MATCH on an id, or aggregate fewer values."}
	case errors.As(err, &rej):
		return &rpcError{Code: codeInvalidParams, Message: withHints("query rejected: " + rej.Reason)}
	case errors.Is(err, errCypherReadOnly):
		return &rpcError{Code: codeInvalidParams, Message: withHints("run_cypher: " + errCypherReadOnly.Error())}
	case errors.Is(err, explore.ErrQueryTimeout):
		return &rpcError{Code: codeInternal, Message: fmt.Sprintf(
			"query timed out after %s; add a LIMIT, anchor the MATCH on an id, or bound variable-length paths", explore.CypherQueryTimeout)}
	}
	return nil
}
