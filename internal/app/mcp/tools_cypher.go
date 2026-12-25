package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/cypher"
	"github.com/vulngraph/vulngraph/internal/cypherlint"
	"github.com/vulngraph/vulngraph/internal/graphschema"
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

// cypherNode renders a run_cypher node with the graph schema's property names
// and types, the ones get_graph_schema lists and a query filters on: flags
// are INT32 0/1, encrypted is 0/1/2, and every column the node's label
// declares is present, zero included, so an absent field never stands in for
// 0. A declared column the node payload does not carry (expires_at, is_admin,
// a package's version, …) is left out: RETURN it as a property to read it.
// id, type and name always lead; public_ip and domain are inventory
// addresses attached after the query, not graph columns.
func cypherNode(n explore.Node) map[string]any {
	// score_known as POST /api/graph/cypher serves it: false is unknown (a
	// label with no score column, a package), so a missing score is never 0.
	out := map[string]any{"id": n.ID, "type": n.Type, "name": n.Name, "score_known": n.ScoreKnown}
	if n.PublicIP != "" {
		out["public_ip"] = n.PublicIP
	}
	if n.Domain != "" {
		out["domain"] = n.Domain
	}
	label, ok := graphschema.NodeLabelByName(graphschema.LabelForAssetType(n.Type))
	if !ok {
		return out
	}
	for _, p := range label.Props {
		if v, ok := cypherNodeProp(n, p.Name); ok {
			out[p.Name] = v
		}
	}
	return out
}

func cypherNodeProp(n explore.Node, name string) (any, bool) {
	flag := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	switch name {
	case "provider":
		return n.Provider, true
	case "region":
		return n.Region, true
	case "account_id":
		return n.AccountID, true
	case "score":
		return n.Score, true
	case "max_score":
		return n.MaxScore, true
	case "privesc_count":
		return n.PrivescCount, true
	case "public_tier":
		return n.PublicTier, true
	case "internet_hops":
		return n.InternetHops.Value(), true
	case "exposed":
		return flag(n.Exposed), true
	case "has_kev":
		return flag(n.HasKEV), true
	case "exploitable":
		return flag(n.Exploitable), true
	case "toxic_combo":
		return flag(n.ToxicCombo), true
	case "public":
		return flag(n.Public), true
	case "trust_entry":
		return n.TrustEntry, true
	case "encrypted":
		switch n.Encryption {
		case explore.EncryptionUnencrypted:
			return 0, true
		case explore.EncryptionEncrypted:
			return 1, true
		case explore.EncryptionUnknown:
			return 2, true
		}
	}
	return nil, false
}

func cypherNodes(nodes []explore.Node) []map[string]any {
	out := make([]map[string]any, len(nodes))
	for i, n := range nodes {
		out[i] = cypherNode(n)
	}
	return out
}
