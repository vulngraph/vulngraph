package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/cypherlint"
	"github.com/vulngraph/vulngraph/internal/graphquery"
	"github.com/vulngraph/vulngraph/pkg/promptfence"
)

// erringCypher fails every query with err.
type erringCypher struct{ err error }

func (f erringCypher) RunCypher(context.Context, string, int, int) (explore.Result, error) {
	return explore.Result{}, f.err
}

func cypherHandler(cy GraphCypher) *Handler {
	return NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, cy, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithCypherLimit(unlimited{})
}

// A query the engine refuses reaches the agent as invalid params with the
// engine's reason and the schema linter's hint, not "tool execution failed".
func TestRunCypher_RejectionIsInvalidParamsWithHints(t *testing.T) {
	const q = "MATCH (w:K8sWorkload)-[:ExecutesAs]->(r:IamRole) RETURN w LIMIT 1"
	h := cypherHandler(erringCypher{fmt.Errorf("RunCypher: %w", &explore.QueryRejection{Reason: "Binder exception: no rel table"})})
	resp := rpc(t, h, toolCall(t, "run_cypher", map[string]any{"query": q}))
	require.NotNil(t, resp.Error)
	require.Equal(t, codeInvalidParams, resp.Error.Code)
	require.Contains(t, resp.Error.Message, "query rejected: Binder exception: no rel table")
	require.Contains(t, resp.Error.Message, "Schema check: line 1 col 25:")
	require.Contains(t, resp.Error.Message, "ExecutesAsK8sWorkload")
	require.NotContains(t, resp.Error.Message, "RunCypher:", "the wrapping stays in the log")
}

// The worker's own refusal of an unbound parameter (graphstore's
// RunCypherBudget, or the engine's "Parameter id not found.") crosses the RPC
// as a rejection, so an agent whose query got past this tool's own check
// still gets invalid params naming it, never "tool execution failed".
func TestRunCypher_WorkerParameterRefusalIsInvalidParams(t *testing.T) {
	h := cypherHandler(erringCypher{fmt.Errorf("RunCypher: %w", &explore.QueryRejection{Reason: "Parameter id not found."})})
	resp := rpc(t, h, toolCall(t, "run_cypher", map[string]any{"query": "MATCH (a:Asset) RETURN a LIMIT 1"}))
	require.NotNil(t, resp.Error)
	require.Equal(t, codeInvalidParams, resp.Error.Code)
	require.Contains(t, resp.Error.Message, "Parameter id not found.")
}

func TestRunCypher_ReadOnlyRefusalIsInvalidParams(t *testing.T) {
	h := cypherHandler(&fakeCypher{})
	resp := rpc(t, h, toolCall(t, "run_cypher", map[string]any{"query": "MATCH (n:Nope) SET n.x = 1"}))
	require.NotNil(t, resp.Error)
	require.Equal(t, codeInvalidParams, resp.Error.Code)
	require.Contains(t, resp.Error.Message, "only single read-only queries are permitted")
	require.Contains(t, resp.Error.Message, `node label "Nope" does not exist`)
}

func TestRunCypher_TimeoutSaysSo(t *testing.T) {
	h := cypherHandler(erringCypher{fmt.Errorf("RPC /internal/graph/cypher: %w", explore.ErrQueryTimeout)})
	resp := rpc(t, h, toolCall(t, "run_cypher", map[string]any{"query": "MATCH (a:Asset) RETURN a"}))
	require.NotNil(t, resp.Error)
	require.Equal(t, "query timed out after 10s; add a LIMIT, anchor the MATCH on an id, or bound variable-length paths", resp.Error.Message)
}

// A query past an engine resource limit says which, with what to change.
func TestRunCypher_ResourceLimitSaysSo(t *testing.T) {
	h := cypherHandler(erringCypher{fmt.Errorf("RunCypher: %w",
		&explore.QueryResourceLimit{Reason: "Runtime exception: value nested deeper than 64 levels."})})
	resp := rpc(t, h, toolCall(t, "run_cypher", map[string]any{"query": "MATCH (a:Asset) RETURN a"}))
	require.NotNil(t, resp.Error)
	require.Equal(t, codeInternal, resp.Error.Code)
	require.Equal(t, "query exceeded a resource limit: Runtime exception: value nested deeper than 64 levels. "+
		"Add a LIMIT, anchor the MATCH on an id, or aggregate fewer values.", resp.Error.Message)
}

// countingCypher counts the queries that reach it.
type countingCypher struct{ calls int }

func (c *countingCypher) RunCypher(context.Context, string, int, int) (explore.Result, error) {
	c.calls++
	return explore.Result{}, nil
}

// A query over the parser's length cap is refused as invalid params by
// run_cypher and validate_cypher before the guard or the linter lexes it.
func TestCypherTools_RefuseOverlongQueryUnlexed(t *testing.T) {
	q := "RETURN 1" + strings.Repeat(" + 1", 512<<10) + " AS s"
	runner := &countingCypher{}
	h := cypherHandler(runner)
	// Lexing the text, timed in the same run so a loaded machine slows both
	// sides alike: the guard and the linter each lex it at least once.
	// Warm the lexer on a slice of the text first, so the sample is not a
	// cold first call.
	graphquery.IsReadOnly(q[:len(q)/8])
	start := time.Now()
	graphquery.IsReadOnly(q)
	lex := time.Since(start)
	for _, tool := range []string{"run_cypher", toolValidateCypher} {
		call := toolCall(t, tool, map[string]any{"query": q})
		start = time.Now()
		resp := rpc(t, h, call)
		took := time.Since(start)
		require.NotNil(t, resp.Error, tool)
		require.Equal(t, codeInvalidParams, resp.Error.Code, tool)
		require.Contains(t, resp.Error.Message, "bytes long, over the limit of 65536 bytes", tool)
		require.NotContains(t, resp.Error.Message, "Schema check", "%s: the linter saw the text", tool)
		// Decoding the 2 MB call is most of it (tens of ms under the race
		// detector); lexing it took 230-850 ms.
		require.Less(t, took, lex/2, "%s took %s; lexing the text takes %s", tool, took, lex)
	}
	require.Zero(t, runner.calls, "an overlong query reached the engine")
}

func TestRunCypher_OtherFailuresStayGeneric(t *testing.T) {
	h := cypherHandler(erringCypher{errors.New("graph engine: segfault at 0xdead")})
	resp := rpc(t, h, toolCall(t, "run_cypher", map[string]any{"query": "MATCH (a:Asset) RETURN a LIMIT 1"}))
	requireToolError(t, resp)
	require.Equal(t, "tool execution failed", toolErrorText(t, resp))
}

func validateCypherCall(t *testing.T, h *Handler, q string) map[string]any {
	t.Helper()
	resp := rpc(t, h, toolCall(t, toolValidateCypher, map[string]any{"query": q}))
	require.Nil(t, resp.Error)
	text := resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	body := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(text), promptfence.Open), promptfence.Close)
	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(body)), &out))
	return out
}

// validate_cypher needs no graph engine and never runs the query.
func TestValidateCypherTool(t *testing.T) {
	h := newHandler() // no CypherRunner wired
	out := validateCypherCall(t, h, "MATCH (a:Asset) RETURN a LIMIT 1")
	require.Equal(t, true, out["ok"])
	require.Empty(t, out["errors"])

	out = validateCypherCall(t, h, "MATCH (g:Group) WHERE g.nme = 'x' RETURN g LIMIT 1")
	require.Equal(t, false, out["ok"])
	issues := out["errors"].([]any)
	require.Len(t, issues, 2)
	first := issues[0].(map[string]any)
	require.Equal(t, cypherlint.CodeReservedLabel, first["code"])
	require.Contains(t, first["hint"], "`Group`")
	require.Equal(t, "did you mean name?", issues[1].(map[string]any)["hint"])

	resp := rpc(t, h, toolCall(t, toolValidateCypher, map[string]any{}))
	require.NotNil(t, resp.Error)
	require.Equal(t, codeInvalidParams, resp.Error.Code)
}

// run_cypher takes no parameter values, so a query that references one (a
// named query copied with its $id) is the caller's to fix: invalid params
// naming every missing parameter, not "tool execution failed" from the engine.
func TestRunCypher_MissingParametersAreNamed(t *testing.T) {
	runner := &countingCypher{}
	h := cypherHandler(runner)
	for q, want := range map[string]string{
		"MATCH (a:Asset {id: $id}) RETURN a":                                                    "references $id, but run_cypher takes no parameter values, so it is missing",
		"MATCH (s:Asset {id: $src_id}), (d:Asset {id: $dst_id}) WHERE s.id <> $src_id RETURN s": "references $src_id, $dst_id, but run_cypher takes no parameter values, so they are missing",
		"MATCH (r:Repo) WHERE r.id STARTS WITH $org RETURN r":                                   "references $org,",
	} {
		resp := rpc(t, h, toolCall(t, "run_cypher", map[string]any{"query": q}))
		require.NotNil(t, resp.Error, q)
		require.Equal(t, codeInvalidParams, resp.Error.Code, q)
		require.Contains(t, resp.Error.Message, want, q)
	}
	require.Zero(t, runner.calls, "a query with an unsupplied parameter reached the engine")

	// A $ inside a string literal or a comment is no parameter.
	resp := rpc(t, h, toolCall(t, "run_cypher", map[string]any{"query": "MATCH (a:Asset) WHERE a.name = '$id' RETURN a // $x"}))
	require.Nil(t, resp.Error)
	require.Equal(t, 1, runner.calls)
}

// resultCypher answers every query with res.
type resultCypher struct{ res explore.Result }

func (f resultCypher) RunCypher(context.Context, string, int, int) (explore.Result, error) {
	return f.res, nil
}

// A node comes back under the schema's names and types, so an agent can copy
// a value straight into a query: flags are INT32 0/1, encrypted is 0/1/2, and
// a zero flag is present rather than omitted.
func TestRunCypher_NodesUseSchemaNamesAndTypes(t *testing.T) {
	ec2 := explore.Node{ID: "i-0example", Type: "ec2_instance", Name: "web", Provider: "aws", AccountID: "111111111111",
		Score: 80, ScoreKnown: true, Exposed: true, ToxicCombo: true, Public: true, Encryption: explore.EncryptionUnknown, MaxScore: 64,
		InternetHops: explore.NewReachDistance(0)}
	role := explore.Node{ID: "arn:aws:iam::111111111111:role/app", Type: "iam_role", Name: "app", Provider: "aws", TrustEntry: "service"}
	repo := explore.Node{ID: "example-org/repo", Type: "github_repo", Name: "repo", Provider: "github"}
	h := cypherHandler(resultCypher{explore.Result{Nodes: []explore.Node{ec2, role, repo}}})
	out := toolResult(t, h, "run_cypher", map[string]any{"query": "MATCH (a) RETURN a LIMIT 3"})
	nodes := out["nodes"].([]any)
	require.Len(t, nodes, 3)

	a := nodes[0].(map[string]any)
	for k, want := range map[string]float64{"exposed": 1, "toxic_combo": 1, "public": 1, "has_kev": 0, "exploitable": 0,
		"encrypted": 2, "score": 80, "max_score": 64, "privesc_count": 0, "public_tier": 0, "internet_hops": 0} {
		require.Equal(t, want, a[k], k)
	}
	require.NotContains(t, a, "encryption", "the column is named encrypted")

	r := nodes[1].(map[string]any)
	require.Equal(t, "service", r["trust_entry"])
	require.Equal(t, float64(0), r["exposed"])
	require.Equal(t, float64(-2), r["internet_hops"], "unmeasured reach stays -2")
	require.NotContains(t, r, "encrypted", "IamRole declares no encrypted column")

	g := nodes[2].(map[string]any)
	require.Equal(t, "example-org/repo", g["id"])
	require.Equal(t, "github", g["provider"])
	require.NotContains(t, g, "exposed", "Repo declares no signal columns")
	require.NotContains(t, g, "score")
	// score_known as the REST node carries it: a measured score on the
	// instance, unknown on the repo (its label has no score column).
	require.Equal(t, true, a["score_known"])
	require.Equal(t, false, g["score_known"])
}
