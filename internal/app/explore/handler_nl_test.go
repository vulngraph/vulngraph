package explore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/llm"
)

// scriptedTranslator answers every question with tr, or fails with err.
type scriptedTranslator struct {
	tr  CypherTranslation
	err error
}

func (s scriptedTranslator) TranslateToCypher(context.Context, string) (CypherTranslation, error) {
	return s.tr, s.err
}

// erroringCypher fails every query with err.
type erroringCypher struct{ err error }

func (e erroringCypher) RunCypher(context.Context, string, int, int) (Result, error) {
	return Result{}, e.err
}

func postNL(t *testing.T, h *Handler, question string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	body := fmt.Sprintf(`{"question":%q}`, question)
	h.NL(rec, httptest.NewRequest(http.MethodPost, "/api/graph/nl", strings.NewReader(body)))
	return rec
}

// The answer carries the model's reading of the question and, separately, the
// service's own check of which stated filters the query does not apply.
func TestNL_ReturnsInterpretationAndUnappliedParts(t *testing.T) {
	tr := CypherTranslation{
		Cypher:         "MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole) RETURN r, e, t LIMIT 50",
		Interpretation: "IAM roles with a CanEscalateTo path to another role",
		NotApplied:     []UnappliedTerm{{Term: "admin", Reason: "no admin property on IamRole"}},
	}
	h := NewHandler(NewService(&fakeRepo{}, WithCypherTranslator(scriptedTranslator{tr: tr})), &fakeCypher{})
	rec := postNL(t, h, "which IAM roles can escalate to admin")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, tr.Cypher, got["generated_cypher"])
	require.Equal(t, tr.Interpretation, got["interpretation"])
	require.Equal(t, []any{map[string]any{"term": "admin", "reason": "no admin property on IamRole"}}, got["not_applied"])
	filters := got["unapplied_filters"].([]any)
	require.Len(t, filters, 1, "the check is the service's own, not the model's")
	require.Equal(t, "admin", filters[0].(map[string]any)["name"])
	require.Contains(t, filters[0].(map[string]any)["hint"], "admin_known = 1 AND is_admin = 1")
	require.Equal(t, false, got["confirmed_only_exposure"])
}

// An exposure question answered by exposed = 1 is kept to the confirmed tier,
// and the answer says so.
func TestNL_ConfirmedOnlyExposureIsReported(t *testing.T) {
	tr := CypherTranslation{Cypher: "MATCH (a:Asset) WHERE a.exposed = 1 RETURN a LIMIT 50"}
	h := NewHandler(NewService(&fakeRepo{}, WithCypherTranslator(scriptedTranslator{tr: tr})), &fakeCypher{})
	rec := postNL(t, h, "which assets are exposed to the internet")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"confirmed_only_exposure":true`)
}

// The result row count the engine reports reaches the caller, so a LIMIT
// reached on deduplicated nodes is still visible.
func TestNL_CarriesTheResultRowCount(t *testing.T) {
	rows := 50
	tr := CypherTranslation{Cypher: "MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole) RETURN r,e,t LIMIT 50"}
	h := NewHandler(NewService(&fakeRepo{}, WithCypherTranslator(scriptedTranslator{tr: tr})), fixedResultCypher{Result{ResultRows: &rows}})
	rec := postNL(t, h, "roles that can escalate")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"result_rows":50`)
}

type fixedResultCypher struct{ res Result }

func (f fixedResultCypher) RunCypher(context.Context, string, int, int) (Result, error) {
	return f.res, nil
}

// A blank question is the caller's mistake, not an LLM call.
func TestNL_BlankQuestionIs400(t *testing.T) {
	h := NewHandler(NewService(&fakeRepo{}, WithCypherTranslator(scriptedTranslator{err: errors.New("must not be called")})), &fakeCypher{})
	require.Equal(t, http.StatusBadRequest, postNL(t, h, "   ").Code)
}

// A caller who stopped the question gets no 503 and no body: nothing failed.
func TestNL_CancelledIsNotAFailure(t *testing.T) {
	h := NewHandler(NewService(&fakeRepo{}, WithCypherTranslator(scriptedTranslator{err: fmt.Errorf("do: %w", context.Canceled)})), &fakeCypher{})
	rec := postNL(t, h, "q")
	require.NotEqual(t, http.StatusServiceUnavailable, rec.Code)
	require.Empty(t, rec.Body.String())
}

// With nothing unapplied the lists are empty arrays, never null: the UI reads
// an absent list as unknown.
func TestNL_EmptyListsAreArrays(t *testing.T) {
	tr := CypherTranslation{Cypher: "MATCH (a:Asset) WHERE a.has_kev = 1 RETURN a LIMIT 5"}
	h := NewHandler(NewService(&fakeRepo{}, WithCypherTranslator(scriptedTranslator{tr: tr})), &fakeCypher{})
	rec := postNL(t, h, "assets with KEV findings")
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"not_applied":[]`)
	require.Contains(t, rec.Body.String(), `"unapplied_filters":[]`)
	require.Contains(t, rec.Body.String(), `"interpretation":""`)
}

// Every failure answers with a status and a reason a person can act on —
// never a bare "query failed" for a configuration, budget or provider problem.
func TestNL_EveryFailureNamesItsReason(t *testing.T) {
	good := CypherTranslation{Cypher: "MATCH (a:Asset) RETURN a LIMIT 1"}
	provider := errors.New("openai: upstream returned 400: model does not support chat completions")
	for _, tc := range []struct {
		name       string
		translator CypherTranslator
		runner     CypherRunner
		wantStatus int
		wantDetail string
	}{
		{"no translator", nil, &fakeCypher{}, http.StatusBadRequest, "not configured"},
		{"budget spent", scriptedTranslator{err: fmt.Errorf("do: %w", llm.ErrBudgetExceeded)}, &fakeCypher{}, http.StatusServiceUnavailable, "monthly AI budget is spent"},
		{"budget unreadable", scriptedTranslator{err: llm.ErrBudgetUnknown}, &fakeCypher{}, http.StatusServiceUnavailable, "spend could not be read"},
		{"provider timeout", scriptedTranslator{err: fmt.Errorf("do: %w", context.DeadlineExceeded)}, &fakeCypher{}, http.StatusGatewayTimeout, "did not answer in time"},
		{"provider error", scriptedTranslator{err: provider}, &fakeCypher{}, http.StatusServiceUnavailable, "AI provider returned an error"},
		{"write cypher", scriptedTranslator{tr: CypherTranslation{Cypher: "MATCH (n) DETACH DELETE n"}}, &fakeCypher{}, http.StatusUnprocessableEntity, "not read-only"},
		{"engine rejects", scriptedTranslator{tr: good}, erroringCypher{&QueryRejection{Reason: "Binder exception: table Foo does not exist."}}, http.StatusUnprocessableEntity, "table Foo does not exist. Rephrase"},
		{"engine limit", scriptedTranslator{tr: good}, erroringCypher{&QueryResourceLimit{Reason: "buffer pool is full."}}, http.StatusUnprocessableEntity, "resource limit"},
		{"engine timeout", scriptedTranslator{tr: good}, erroringCypher{fmt.Errorf("rpc: %w", ErrQueryTimeout)}, http.StatusGatewayTimeout, "timed out on the graph engine"},
		{"engine unavailable", scriptedTranslator{tr: good}, erroringCypher{&EngineUnavailable{Reason: "worker restarting"}}, http.StatusServiceUnavailable, "worker restarting"},
		{"anything else", scriptedTranslator{tr: good}, erroringCypher{errors.New("boom")}, http.StatusInternalServerError, "server log"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts []Option
			if tc.translator != nil {
				opts = append(opts, WithCypherTranslator(tc.translator))
			}
			h := NewHandler(NewService(&fakeRepo{}, opts...), tc.runner)
			rec := postNL(t, h, "q")
			require.Equal(t, tc.wantStatus, rec.Code, rec.Body.String())
			var p struct {
				Detail string `json:"detail"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &p))
			require.Contains(t, p.Detail, tc.wantDetail)
			require.NotContains(t, p.Detail, "openai", "the provider's raw error stays in the log")
		})
	}
}
