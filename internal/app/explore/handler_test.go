package explore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphquery"
	"github.com/vulngraph/vulngraph/pkg/errs"
)

func newTestHandler() *Handler {
	repo := graph()
	repo.seeds = []Node{{ID: "a"}}
	return NewHandler(NewService(repo), nil)
}

func TestQueryHandler_RunsSpec(t *testing.T) {
	h := newTestHandler()
	body := `{"seed":{"ids":["a"]},"traverse":[{"direction":"out","max_hops":1}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/graph/query", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.Query(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var res Result
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res))
	require.NotEmpty(t, res.Nodes)
	require.NotEmpty(t, res.Edges)
}

func TestQueryHandler_BadJSON_400(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest(http.MethodPost, "/api/graph/query", strings.NewReader("not json"))
	rec := httptest.NewRecorder()
	h.Query(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestQueryHandler_NoSeed_400(t *testing.T) {
	h := NewHandler(NewService(&fakeRepo{}), nil) // empty seeds
	body := `{"seed":{"ids":["x"]}}`
	req := httptest.NewRequest(http.MethodPost, "/api/graph/query", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.Query(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestQueryHandler_TraverseStepCap(t *testing.T) {
	steps := func(n int) string {
		return `{"seed":{"ids":["a"]},"traverse":[` + strings.TrimSuffix(strings.Repeat(`{"max_hops":1},`, n), ",") + `]}`
	}
	for _, tc := range []struct {
		steps int
		want  int
	}{
		{maxTraverseSteps, http.StatusOK},
		{maxTraverseSteps + 1, http.StatusBadRequest},
		{1000, http.StatusBadRequest},
	} {
		repo := graph()
		repo.seeds = []Node{{ID: "a"}}
		h := NewHandler(NewService(repo), nil)
		rec := httptest.NewRecorder()
		h.Query(rec, httptest.NewRequest(http.MethodPost, "/api/graph/query", strings.NewReader(steps(tc.steps))))
		require.Equal(t, tc.want, rec.Code, "%d steps", tc.steps)
		if tc.want == http.StatusBadRequest {
			require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
			require.Contains(t, rec.Body.String(), fmt.Sprintf("at most %d steps", maxTraverseSteps))
		}
	}
}

func TestTranslateHandler_ReturnsSpec(t *testing.T) {
	tr := &fakeTranslator{spec: GraphQuerySpec{Seed: NodeMatch{Types: []string{"ec2_instance"}}}}
	h := NewHandler(NewService(graph(), WithTranslator(tr)), nil)
	body := `{"natural_language":"show ec2 instances"}`
	req := httptest.NewRequest(http.MethodPost, "/api/graph/translate", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.Translate(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var spec GraphQuerySpec
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &spec))
	require.Equal(t, []string{"ec2_instance"}, spec.Seed.Types)
}

func TestTranslateHandler_Unavailable_400(t *testing.T) {
	h := newTestHandler() // no translator wired
	req := httptest.NewRequest(http.MethodPost, "/api/graph/translate", strings.NewReader(`{"natural_language":"x"}`))
	rec := httptest.NewRecorder()
	h.Translate(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestExpandHandler_RequiresID_400(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/graph/expand", nil)
	rec := httptest.NewRecorder()
	h.Expand(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestExpandHandler_OK(t *testing.T) {
	h := newTestHandler()
	req := httptest.NewRequest(http.MethodGet, "/api/graph/expand?id=a&dir=out", nil)
	rec := httptest.NewRecorder()
	h.Expand(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
}

// Cypher is a read-only endpoint gated by RequireAuth (any authenticated user),
// not RequireRole(Admin) — there is no NonAdmin_403 to enforce here. Auth is
// verified at the mux layer in httpsrv/server.go. These tests cover the handler
// logic: 503 when the graph engine is unavailable and 400 for malformed input.

func TestCypherHandler_Unavailable_503(t *testing.T) {
	// nil CypherRunner → the graph engine not configured → 503 (errs.Unavailable).
	h := NewHandler(NewService(&fakeRepo{}), nil)
	req := httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(`{"query":"MATCH (n) RETURN n"}`))
	rec := httptest.NewRecorder()
	h.Cypher(rec, req)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)

	rec = httptest.NewRecorder()
	h.NL(rec, httptest.NewRequest(http.MethodPost, "/api/graph/nl", strings.NewReader(`{"question":"q"}`)))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// capturingCypher records the caps it was handed.
type capturingCypher struct{ maxNodes, maxEdges int }

func (c *capturingCypher) RunCypher(_ context.Context, _ string, maxNodes, maxEdges int) (Result, error) {
	c.maxNodes, c.maxEdges = maxNodes, maxEdges
	return Result{}, nil
}

type constCypherTranslator struct{}

func (constCypherTranslator) TranslateToCypher(context.Context, string) (CypherTranslation, error) {
	return CypherTranslation{Cypher: "MATCH (n) RETURN n"}, nil
}

// Both Cypher endpoints apply the documented caps: omitted → 500/2000, larger
// than the hard cap → 2000/5000, and NL passes the client's caps through.
func TestCypherEndpoints_ApplyDocumentedCaps(t *testing.T) {
	cases := []struct {
		name               string
		caps               string
		wantNodes, wantEdg int
	}{
		{"omitted uses the defaults", ``, 500, 2000},
		{"within range passes through", `,"max_nodes":10,"max_edges":20`, 10, 20},
		{"above the hard cap is clamped", `,"max_nodes":99999,"max_edges":99999`, 2000, 5000},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &capturingCypher{}
			h := NewHandler(NewService(&fakeRepo{}, WithCypherTranslator(constCypherTranslator{})), c)
			rec := httptest.NewRecorder()
			h.Cypher(rec, httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(`{"query":"MATCH (n) RETURN n"`+tc.caps+`}`)))
			require.Equal(t, http.StatusOK, rec.Code)
			require.Equal(t, []int{tc.wantNodes, tc.wantEdg}, []int{c.maxNodes, c.maxEdges}, "cypher")

			c = &capturingCypher{}
			h = NewHandler(NewService(&fakeRepo{}, WithCypherTranslator(constCypherTranslator{})), c)
			rec = httptest.NewRecorder()
			h.NL(rec, httptest.NewRequest(http.MethodPost, "/api/graph/nl", strings.NewReader(`{"question":"q"`+tc.caps+`}`)))
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Equal(t, []int{tc.wantNodes, tc.wantEdg}, []int{c.maxNodes, c.maxEdges}, "nl")
		})
	}
}

// The NL endpoint documents 503 when the graph engine is not wired.
func TestNLHandler_Unavailable_503(t *testing.T) {
	h := NewHandler(NewService(&fakeRepo{}), nil)
	req := httptest.NewRequest(http.MethodPost, "/api/graph/nl", strings.NewReader(`{"question":"q"}`))
	rec := httptest.NewRecorder()
	h.NL(rec, req)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestCypherHandler_EmptyQuery_400(t *testing.T) {
	h := NewHandler(NewService(&fakeRepo{}), &fakeCypher{})
	req := httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(`{"query":""}`))
	rec := httptest.NewRecorder()
	h.Cypher(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

// A query the read-only guard rejects is a client error, never a 500.
func TestCypherHandler_RejectedQuery_400(t *testing.T) {
	h := NewHandler(NewService(&fakeRepo{}), &fakeCypher{})
	for _, q := range []string{
		"MATCH (n) SET n.x = 1 RETURN n",
		"CREATE (n:Asset)",
		"MATCH (n) RETURN n; MATCH (m) DETACH DELETE m",
		"not cypher at all",
	} {
		body, err := json.Marshal(map[string]string{"query": q})
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		h.Cypher(rec, httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(string(body))))
		require.Equal(t, http.StatusBadRequest, rec.Code, q)
	}

	rec := httptest.NewRecorder()
	h.Cypher(rec, httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(`{"query":"MATCH (n) RETURN n LIMIT 1"}`)))
	require.Equal(t, http.StatusOK, rec.Code)
}

// Engine outcomes map to distinct statuses: a rejection is the caller's 400
// with the engine's reason, a resource limit 422 with it, a timeout 504,
// anything else an opaque 500.
func TestCypherHandler_EngineErrorStatuses(t *testing.T) {
	const q = "MATCH (n:Asset) RETURN n"
	cases := []struct {
		err    error
		status int
		detail string
	}{
		{fmt.Errorf("RunCypher: %w", &QueryRejection{Reason: "Binder exception: Table Nope does not exist."}),
			http.StatusBadRequest, "Binder exception: Table Nope does not exist."},
		{fmt.Errorf("RunCypher: %w", &QueryRejection{Reason: "Binder exception: the query binds more than 10000 variables and projected items, the limit."}),
			http.StatusBadRequest, "more than 10000 variables"},
		{fmt.Errorf("RunCypher: %w", &QueryResourceLimit{Reason: "Buffer manager exception: Unable to allocate memory! The buffer pool is full and no memory could be freed!"}),
			http.StatusUnprocessableEntity, "query exceeded a resource limit: Buffer manager exception: Unable to allocate memory!"},
		{fmt.Errorf("RunCypher: %w", &QueryResourceLimit{Reason: "Runtime exception: value nested deeper than 64 levels."}),
			http.StatusUnprocessableEntity, "query exceeded a resource limit: Runtime exception: value nested deeper than 64 levels."},
		{fmt.Errorf("RPC /internal/graph/cypher: %w", ErrQueryTimeout), http.StatusGatewayTimeout, "graph query timed out"},
		{errors.New("Runtime exception: internal error: executor bug"), http.StatusInternalServerError, "graph cypher failed"},
		{errors.New("RPC /internal/graph/cypher: HTTP 500"), http.StatusInternalServerError, "graph cypher failed"},
	}
	for _, c := range cases {
		h := NewHandler(NewService(&fakeRepo{}), &perQueryCypher{errFor: map[string]error{q: c.err}})
		rec := httptest.NewRecorder()
		h.Cypher(rec, httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(`{"query":"`+q+`"}`)))
		require.Equal(t, c.status, rec.Code, c.err.Error())
		require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
		var p struct {
			Detail string `json:"detail"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &p))
		require.Contains(t, p.Detail, c.detail)
		require.NotContains(t, p.Detail, "RPC /internal", "transport internals stay in the log")
		require.NotContains(t, p.Detail, "executor bug", "internal errors stay in the log")
	}
}

// A query over the parser's length cap is refused before the read-only
// guard or the linter lexes it, by both Cypher endpoints.
func TestCypherEndpoints_RefuseOverlongQueryUnlexed(t *testing.T) {
	q := "RETURN 1" + strings.Repeat(" + 1", 512<<10) + " AS s"
	body, err := json.Marshal(map[string]string{"query": q})
	require.NoError(t, err)
	// Lexing the text, timed in the same run so a loaded machine slows both
	// sides alike: the guard and the linter each lex it at least once.
	// Warm the lexer on a slice of the text first, so the sample is not a
	// cold first call.
	graphquery.IsReadOnly(q[:len(q)/8])
	start := time.Now()
	graphquery.IsReadOnly(q)
	lex := time.Since(start)
	runner := &countingCypher{}
	h := NewHandler(NewService(&fakeRepo{}), runner)
	for _, c := range []struct {
		path  string
		serve http.HandlerFunc
	}{
		{"/api/graph/cypher", h.Cypher},
		{"/api/graph/cypher/validate", h.ValidateCypher},
	} {
		rec := httptest.NewRecorder()
		start = time.Now()
		c.serve(rec, httptest.NewRequest(http.MethodPost, c.path, bytes.NewReader(body)))
		took := time.Since(start)
		require.Equal(t, http.StatusBadRequest, rec.Code, c.path)
		var p errs.ErrorResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &p))
		require.Contains(t, p.Detail, "bytes long, over the limit of 65536 bytes", c.path)
		require.Nil(t, p.ValidationErrors, "%s: the linter saw the text", c.path)
		// Decoding the 2 MB body is most of it (tens of ms under the race
		// detector); lexing it took 230-850 ms.
		require.Less(t, took, lex/2, "%s took %s; lexing the text takes %s", c.path, took, lex)
	}
	require.Zero(t, runner.calls, "an overlong query reached the engine")
}

type countingCypher struct{ calls int }

func (c *countingCypher) RunCypher(context.Context, string, int, int) (Result, error) {
	c.calls++
	return Result{}, nil
}

// The worker's typed err_code, not its message, decides the sentinel.
func TestEngineRPCRepo_DecodesTypedErrors(t *testing.T) {
	status := http.StatusBadRequest
	write := func(w http.ResponseWriter, _ *http.Request) {
		switch status {
		case http.StatusBadRequest:
			errs.WriteHTTPError(w, errs.InvalidInput("Parser exception: bad"))
		case http.StatusGatewayTimeout:
			errs.WriteHTTPError(w, errs.Timeout("graph query timed out"))
		case http.StatusUnprocessableEntity:
			errs.WriteHTTPError(w, errs.Unprocessable("Runtime exception: value nested deeper than 64 levels."))
		default:
			errs.WriteHTTPError(w, errs.Internal("Runtime exception: boom"))
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(write))
	defer srv.Close()
	rpc := NewEngineRPCRepo(srv.URL, "")

	_, err := rpc.RunCypher(context.Background(), "q", 1, 1)
	var rej *QueryRejection
	require.ErrorAs(t, err, &rej)
	require.Equal(t, "Parser exception: bad", rej.Reason)

	status = http.StatusGatewayTimeout
	_, err = rpc.RunCypher(context.Background(), "q", 1, 1)
	require.ErrorIs(t, err, ErrQueryTimeout)
	require.NotErrorIs(t, err, ErrInvalidQuery)

	status = http.StatusUnprocessableEntity
	_, err = rpc.RunCypher(context.Background(), "q", 1, 1)
	var lim *QueryResourceLimit
	require.ErrorAs(t, err, &lim)
	require.Equal(t, "Runtime exception: value nested deeper than 64 levels.", lim.Reason)
	require.ErrorIs(t, err, ErrQueryResourceLimit)
	require.NotErrorIs(t, err, ErrInvalidQuery)

	status = http.StatusInternalServerError
	_, err = rpc.RunCypher(context.Background(), "q", 1, 1)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrInvalidQuery)
	require.NotErrorIs(t, err, ErrQueryTimeout)
	require.NotErrorIs(t, err, ErrQueryResourceLimit)
}

// fakeCypher satisfies CypherRunner for handler tests.
type fakeCypher struct{}

func (f *fakeCypher) RunCypher(_ context.Context, _ string, _, _ int) (Result, error) {
	return Result{}, nil
}

// perQueryCypher returns a different Result per query text, so one QueryHealth
// call can exercise every outcome at once.
type perQueryCypher struct {
	byQuery map[string]Result
	errFor  map[string]error
}

func (c *perQueryCypher) RunCypher(_ context.Context, q string, _, _ int) (Result, error) {
	if err := c.errFor[q]; err != nil {
		return Result{}, err
	}
	return c.byQuery[q], nil
}

// A probe failure is reported as a fixed category; the engine's raw error
// (which can carry query text and graph internals) is logged, never echoed.
func TestQueryHealth_DoesNotEchoRawErrors(t *testing.T) {
	cypher := &perQueryCypher{
		byQuery: map[string]Result{},
		errFor: map[string]error{
			"BROKEN": errors.New("graph engine: binder error near MATCH (a:SecretTable)"),
			"SLOW":   fmt.Errorf("run: %w", context.DeadlineExceeded),
		},
	}
	h := NewHandler(NewService(graph()), cypher).WithNamedQueries([]NamedQueryEntry{
		{Name: "broken", Query: "BROKEN"},
		{Name: "slow", Query: "SLOW"},
	})
	rec := httptest.NewRecorder()
	h.QueryHealth(rec, httptest.NewRequest(http.MethodGet, "/api/graph/queries/health", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.NotContains(t, rec.Body.String(), "SecretTable")
	require.NotContains(t, rec.Body.String(), "binder")

	var got []struct {
		Name  string `json:"name"`
		Error string `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Len(t, got, 2)
	require.Equal(t, "probe failed (see server logs)", got[0].Error)
	require.Equal(t, "probe timed out", got[1].Error)
}

// TestQueryHealth_ReportsEmptyNotHealthy is the guard for a failure that hid
// two defects: QueryHealth reported healthy for any query
// that merely parsed, so the three CIEM queries built on CanEscalateTo (zero such
// edges ever written) and every query traversing HasRole/ProtectedBy (dropped at
// The graph engine load) all looked fine. A query that runs and can never return anything
// must be visible as empty, and an unprobeable entry must not claim health.
func TestQueryHealth_ReportsEmptyNotHealthy(t *testing.T) {
	cypher := &perQueryCypher{
		byQuery: map[string]Result{
			"GRAPH":  {Nodes: []Node{{ID: "a"}}},
			"SCALAR": {Columns: []string{"c"}, Rows: []map[string]any{{"c": 1}}},
			"EMPTY":  {},
		},
		errFor: map[string]error{"BROKEN": context.DeadlineExceeded},
	}
	h := NewHandler(NewService(graph()), cypher).WithNamedQueries([]NamedQueryEntry{
		{Name: "graph_shape", Query: "GRAPH"},
		{Name: "scalar_shape", Query: "SCALAR"},
		{Name: "dead", Query: "EMPTY"},
		{Name: "broken", Query: "BROKEN"},
		{Name: "parameterised", Query: "EMPTY", Params: []string{"id"}},
	})

	rec := httptest.NewRecorder()
	h.QueryHealth(rec, httptest.NewRequest(http.MethodGet, "/api/graph/queries/health", nil))
	require.Equal(t, http.StatusOK, rec.Code)

	var got []struct {
		Name    string `json:"name"`
		Healthy bool   `json:"healthy"`
		Probed  bool   `json:"probed"`
		Empty   bool   `json:"empty"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	byName := map[string]struct {
		healthy, probed, empty bool
	}{}
	for _, r := range got {
		byName[r.Name] = struct{ healthy, probed, empty bool }{r.Healthy, r.Probed, r.Empty}
	}

	require.Equal(t, struct{ healthy, probed, empty bool }{true, true, false}, byName["graph_shape"])
	// A scalar result is a real result: aggregates populate Rows, not Nodes.
	require.Equal(t, struct{ healthy, probed, empty bool }{true, true, false}, byName["scalar_shape"])
	// The whole point: runs clean, returns nothing, must not read as a pass.
	require.Equal(t, struct{ healthy, probed, empty bool }{true, true, true}, byName["dead"])
	require.Equal(t, struct{ healthy, probed, empty bool }{false, true, false}, byName["broken"])
	// Cannot be probed → nothing was measured, so it does not claim health.
	require.Equal(t, struct{ healthy, probed, empty bool }{false, false, false}, byName["parameterised"])
}

func TestQueryHealth_ServesOneProbeRunForTheTTL(t *testing.T) {
	cypher := &countingCypher{}
	now := time.Unix(1_700_000_000, 0)
	h := NewHandler(NewService(graph()), cypher).WithNamedQueries([]NamedQueryEntry{
		{Name: "one", Query: "A"}, {Name: "two", Query: "B"},
	})
	h.now = func() time.Time { return now }
	get := func(ctx context.Context) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.QueryHealth(rec, httptest.NewRequest(http.MethodGet, "/api/graph/queries/health", nil).WithContext(ctx))
		require.Equal(t, http.StatusOK, rec.Code)
		return rec
	}
	first := get(context.Background())
	require.Equal(t, 2, cypher.calls)
	now = now.Add(queryHealthTTL - time.Second)
	require.Equal(t, first.Body.String(), get(context.Background()).Body.String())
	require.Equal(t, 2, cypher.calls, "a cached run is served inside the TTL")

	now = now.Add(time.Second)
	get(context.Background())
	require.Equal(t, 4, cypher.calls, "the catalog is probed again once the TTL passes")

	// A run whose caller went away is not cached: its probes measured nothing.
	now = now.Add(queryHealthTTL)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	get(cancelled)
	get(context.Background())
	require.Equal(t, 8, cypher.calls)
}

func TestQueryHealth_NoEngineIsProblem503(t *testing.T) {
	rec := httptest.NewRecorder()
	NewHandler(NewService(graph()), nil).QueryHealth(rec, httptest.NewRequest(http.MethodGet, "/api/graph/queries/health", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
}
