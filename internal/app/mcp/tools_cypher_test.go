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
	"github.com/vulngraph/vulngraph/internal/graphschema"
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
	require.Contains(t, issues[1].(map[string]any)["hint"], "did you mean name?")
	require.Contains(t, issues[1].(map[string]any)["hint"], "Group properties: id, name", "the valid properties come with the guess")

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

// queryCypher keeps the last query it ran.
type queryCypher struct{ last string }

func (c *queryCypher) RunCypher(_ context.Context, q string, _, _ int) (explore.Result, error) {
	c.last = q
	return explore.Result{}, nil
}

// A worked example runs by id with its params bound as literals, through the
// same guard; every caller mistake is invalid params saying what to pass.
func TestRunCypher_ExampleIDBindsParams(t *testing.T) {
	path := graphschema.Example{ID: "attack_path_check", Title: "attack_path_check", Category: "Named queries",
		Cypher: "MATCH p = (s {id: $src_id})-[:CanAssume*1..3]->(d {id: $dst_id}) RETURN p", Params: []string{"src_id", "dst_id"},
		Source: graphschema.ExampleSourceNamedQuery}
	write := graphschema.Example{ID: "bad", Cypher: "MATCH (n) DETACH DELETE n"}
	runner := &queryCypher{}
	h := cypherHandler(runner).WithGraphExamples([]graphschema.Example{path, write})

	out := toolResult(t, h, "run_cypher", map[string]any{"example_id": "attack_path_check",
		"params": map[string]any{"src_id": "arn:aws:iam::111111111111:role/a", "dst_id": "arn:aws:iam::111111111111:role/b"}})
	want := "MATCH p = (s {id: 'arn:aws:iam::111111111111:role/a'})-[:CanAssume*1..3]->(d {id: 'arn:aws:iam::111111111111:role/b'}) RETURN p"
	require.Equal(t, want, runner.last)
	require.Equal(t, want, out["cypher"], "the result says what ran")
	require.Equal(t, "attack_path_check", out["example_id"])

	for name, tc := range map[string]struct {
		args map[string]any
		want string
	}{
		"missing param":    {map[string]any{"example_id": "attack_path_check", "params": map[string]any{"src_id": "a"}}, `missing parameter "dst_id"`},
		"unsafe param":     {map[string]any{"example_id": "attack_path_check", "params": map[string]any{"src_id": "a'}) DETACH DELETE s //", "dst_id": "b"}}, "has a character"},
		"unknown example":  {map[string]any{"example_id": "nope"}, `unknown example_id "nope"`},
		"both":             {map[string]any{"example_id": "attack_path_check", "query": "MATCH (a) RETURN a"}, "not both"},
		"params alone":     {map[string]any{"query": "MATCH (a) RETURN a", "params": map[string]any{"id": "x"}}, "params go with example_id"},
		"non-string param": {map[string]any{"example_id": "attack_path_check", "params": map[string]any{"src_id": 5}}, "params.src_id must be a string"},
	} {
		runner.last = ""
		resp := rpc(t, h, toolCall(t, "run_cypher", tc.args))
		require.NotNil(t, resp.Error, name)
		require.Equal(t, codeInvalidParams, resp.Error.Code, name)
		require.Contains(t, resp.Error.Message, tc.want, name)
		require.Empty(t, runner.last, "%s reached the engine", name)
	}

	resp := rpc(t, h, toolCall(t, "run_cypher", map[string]any{"example_id": "bad"}))
	require.NotNil(t, resp.Error)
	require.Equal(t, codeInvalidParams, resp.Error.Code)
	require.Empty(t, runner.last, "an example is held to the read-only guard too")
}

// Every word of text must appear, wherever it is, so a natural phrase finds
// an example that uses the words apart.
func TestListGraphExamples_TextMatchesEveryWord(t *testing.T) {
	ex := graphschema.Example{ID: "db_path", Title: "Attack chain to a database", Description: "internet entry to rds", Cypher: "MATCH (a:Asset) RETURN a LIMIT 1"}
	other := graphschema.Example{ID: "roles", Title: "Roles", Cypher: "MATCH (r:IamRole) RETURN r LIMIT 1"}
	h := newHandler().WithGraphExamples([]graphschema.Example{ex, other})

	out := toolResult(t, h, toolListGraphExample, map[string]any{"text": "RDS attack internet"})
	require.EqualValues(t, 1, out["count"])
	require.Equal(t, "db_path", out["examples"].([]any)[0].(map[string]any)["id"])
	out = toolResult(t, h, toolListGraphExample, map[string]any{"text": "rds roles"})
	require.EqualValues(t, 0, out["count"], "a word no example holds matches nothing")
	out = toolResult(t, h, toolListGraphExample, map[string]any{"text": "db_path"})
	require.EqualValues(t, 1, out["count"], "the id is searched too")
}

// An empty answer over a relationship declared for other endpoints names the
// siblings, so the guess is corrected on the next call.
func TestRunCypher_EmptyResultNamesSiblingRelationships(t *testing.T) {
	h := cypherHandler(&queryCypher{})
	out := toolResult(t, h, "run_cypher", map[string]any{"query": "MATCH (w)-[:RunsImage]->(i:Asset) RETURN w LIMIT 5"})
	hints, _ := out["empty_result_hints"].([]any)
	require.Len(t, hints, 1)
	require.Contains(t, hints[0], "RunsImageAsset (Asset→Asset)")

	out = toolResult(t, h, "run_cypher", map[string]any{"query": "MATCH (r:IamRole) RETURN r LIMIT 5"})
	require.NotContains(t, out, "empty_result_hints")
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
		Score: 80, ScoreKnown: true, Exposed: true, ToxicCombo: true, Public: true, Encryption: explore.EncryptionUnknown, MaxScore: 64, MaxScoreKnown: true,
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

// An image's max_score of 0 read as "no findings" while it ships packages
// with findings scoring 55: the graph does not roll them in, so the value is
// unknown (null), never a clean 0.
func TestRunCypher_ImageMaxScoreIsUnknown(t *testing.T) {
	img := explore.Node{ID: "image/sha256:0example", Type: "container_image", Name: "web", Provider: "aws"}
	h := cypherHandler(resultCypher{explore.Result{Nodes: []explore.Node{img}}})
	out := toolResult(t, h, "run_cypher", map[string]any{"query": "MATCH (a) RETURN a LIMIT 1"})
	n := out["nodes"].([]any)[0].(map[string]any)
	require.Contains(t, n, "max_score")
	require.Nil(t, n["max_score"])
}

// A row projection or filter of max_score on images read their own findings'
// score with no word that it is not the image's risk, though a node returned
// whole maps it to null: both tools warn, and a query with no max_score or
// no Asset does not.
func TestCypherTools_WarnOnImageMaxScore(t *testing.T) {
	q := "MATCH (a:Asset {type:'container_image'}) WHERE a.max_score >= 50 RETURN a.id, a.max_score"
	h := cypherHandler(resultCypher{explore.Result{Columns: []string{"a.id", "a.max_score"}, Rows: []map[string]any{{"a.id": "image/sha256:0example", "a.max_score": 82}}}})
	out := toolResult(t, h, "run_cypher", map[string]any{"query": q})
	require.Contains(t, out["warnings"], imageMaxScoreWarning)

	v := validateCypherCall(t, newHandler(), q)
	require.Equal(t, true, v["ok"])
	require.Contains(t, v["warnings"], imageMaxScoreWarning)

	for _, quiet := range []string{"MATCH (a:Asset) RETURN a LIMIT 1", "MATCH (r:IamRole) RETURN r.max_score LIMIT 1"} {
		require.NotContains(t, validateCypherCall(t, newHandler(), quiet), "warnings", quiet)
	}
}
