package correctness

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/findingctx"
)

func serve(t *testing.T, h http.HandlerFunc, ctx context.Context, method, path, body string, pathID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
	if pathID != "" {
		req.SetPathValue("id", pathID)
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

// The service checks the admin role itself, so a viewer or analyst who
// reaches the handler past the router is still refused.
func TestMove_NonAdmin_403(t *testing.T) {
	repo := newMemRepo()
	svc := newTestService(repo, Sources{})
	r := fileReport(t, svc, SubjectAsset, "lb-1")
	for _, role := range []auth.Role{auth.RoleViewer, auth.RoleAnalyst} {
		rec := serve(t, NewHandler(svc).Move, session(role), http.MethodPost, "/", `{"status":"confirmed"}`, r.ID)
		assert.Equalf(t, http.StatusForbidden, rec.Code, "%s: %s", role, rec.Body.String())
	}
	assert.Equal(t, StatusReported, repo.reports[r.ID].Status)
}

func TestPin_NonAdmin_403(t *testing.T) {
	repo := newMemRepo()
	svc := newTestService(repo, Sources{Assets: estate()})
	r := fileReport(t, svc, SubjectAsset, "lb-1")
	confirm(t, svc, r.ID)
	body := `{"probe":"asset_present","field":"present","predicate":"equals","expected":true}`
	for _, role := range []auth.Role{auth.RoleViewer, auth.RoleAnalyst} {
		rec := serve(t, NewHandler(svc).Pin, session(role), http.MethodPost, "/", body, r.ID)
		assert.Equalf(t, http.StatusForbidden, rec.Code, "%s: %s", role, rec.Body.String())
	}
	assert.Empty(t, repo.cases)

	rec := serve(t, NewHandler(svc).Pin, session(auth.RoleAdmin), http.MethodPost, "/", body, r.ID)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.Equal(t, true, got["expected"])
	assert.Equal(t, "pending", got["state"])
}

func TestCreate_And_Get(t *testing.T) {
	svc := newTestService(newMemRepo(), Sources{})
	rec := serve(t, NewHandler(svc).Create, session(auth.RoleViewer), http.MethodPost, "/",
		`{"subject_kind":"asset","subject_id":"lb-1","claim":"unreachable","expected":"internet-facing","links":["https://example.com/x"]}`, "")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var created map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	assert.Equal(t, "reported", created["status"])
	assert.NotContains(t, created, "reporter_user_id", "the user id stays off the wire")

	rec = serve(t, NewHandler(svc).Get, session(auth.RoleViewer), http.MethodGet, "/", "", created["id"].(string))
	require.Equal(t, http.StatusOK, rec.Code)

	rec = serve(t, NewHandler(svc).Get, session(auth.RoleViewer), http.MethodGet, "/", "", "not-a-uuid")
	assert.Equal(t, http.StatusNotFound, rec.Code)

	rec = serve(t, NewHandler(svc).Create, session(auth.RoleViewer), http.MethodPost, "/", `{"subject_kind":"asset"}`, "")
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	limited := NewService(newMemRepo(), Sources{}).WithLimiters(denyAll{}, denyAll{})
	rec = serve(t, NewHandler(limited).Create, session(auth.RoleViewer), http.MethodPost, "/",
		`{"subject_kind":"asset","subject_id":"lb-1","claim":"c","expected":"e"}`, "")
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
}

func TestRecheck_EmptyBodyRunsTheFirstCases(t *testing.T) {
	svc := newTestService(newMemRepo(), Sources{Assets: estate()})
	pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
	svc.src = Sources{}
	rec := serve(t, NewHandler(svc).Recheck, session(auth.RoleViewer), http.MethodPost, "/", "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got RecheckResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.Equal(t, 1, got.Unknown, "no asset source: unknown, never pass")
	assert.Zero(t, got.Pass)
}

// The list endpoints take the limit the contract declares, an integer from 1
// to 200, and refuse anything else with an RFC 9457 400: 0, 500, "abc" and
// 2.5 were each answered 200 with a page of a size nobody asked for.
func TestList_LimitOutsideTheContractIs400(t *testing.T) {
	svc := newTestService(newMemRepo(), Sources{})
	h := NewHandler(svc)
	for _, route := range []struct {
		name string
		fn   http.HandlerFunc
	}{{"reports", h.List}, {"truth-cases", h.Cases}} {
		for _, limit := range []string{"0", "-1", "201", "500", "abc", "2.5", "1e2"} {
			rec := serve(t, route.fn, session(auth.RoleViewer), http.MethodGet, "/?limit="+limit, "", "")
			assert.Equalf(t, http.StatusBadRequest, rec.Code, "%s limit=%s: %s", route.name, limit, rec.Body.String())
			assert.Containsf(t, rec.Header().Get("Content-Type"), "application/problem+json", "%s limit=%s", route.name, limit)
		}
		for _, q := range []string{"/", "/?limit=1", "/?limit=200"} {
			rec := serve(t, route.fn, session(auth.RoleViewer), http.MethodGet, q, "", "")
			assert.Equalf(t, http.StatusOK, rec.Code, "%s %s: %s", route.name, q, rec.Body.String())
		}
	}
}

// A re-check limit outside 0..10 is refused, never clamped to the default.
func TestRecheck_LimitOutsideTheContractIs400(t *testing.T) {
	svc := newTestService(newMemRepo(), Sources{})
	for _, body := range []string{`{"limit":-1}`, `{"limit":11}`, `{"limit":2.5}`} {
		rec := serve(t, NewHandler(svc).Recheck, session(auth.RoleViewer), http.MethodPost, "/", body, "")
		assert.Equalf(t, http.StatusBadRequest, rec.Code, "%s: %s", body, rec.Body.String())
	}
}

type fakeFindingCtx struct{ fc findingctx.FindingContext }

func (f fakeFindingCtx) Context(context.Context, string) (findingctx.FindingContext, error) {
	return f.fc, nil
}

func findingCtxWithTitle(title string) findingctx.FindingContext {
	fc := findingctx.FindingContext{}
	fc.Finding = finding.Finding{ID: "f-1", Title: title}
	return fc
}

func TestUnpin_NonAdmin_403(t *testing.T) {
	repo := newMemRepo()
	svc := newTestService(repo, Sources{Assets: estate()})
	c := pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
	for _, role := range []auth.Role{auth.RoleViewer, auth.RoleAnalyst} {
		rec := serve(t, NewHandler(svc).Unpin, session(role), http.MethodDelete, "/", "", c.ID)
		assert.Equalf(t, http.StatusForbidden, rec.Code, "%s: %s", role, rec.Body.String())
	}
	assert.Len(t, repo.cases, 1)
	rec := serve(t, NewHandler(svc).Unpin, session(auth.RoleAdmin), http.MethodDelete, "/", "", c.ID)
	assert.Equal(t, http.StatusNoContent, rec.Code)
}

// A refused re-check names how long to wait, not a fixed minute.
func TestRecheck_429CarriesTheWait(t *testing.T) {
	svc := newTestService(newMemRepo(), Sources{Assets: estate()})
	pinned(t, svc, NewTruthCase{Probe: "asset_present", Field: "present", Predicate: PredEquals, Expected: true})
	svc.WithLimiters(allowAll{}, denyAll{})
	rec := serve(t, NewHandler(svc).Recheck, session(auth.RoleViewer), http.MethodPost, "/", "", "")
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.Equal(t, "3", rec.Header().Get("Retry-After"))
}

// The finding probes read the finding page's own shape, and an unmeasured
// dependents count reads unknown.
func TestFindingProbes(t *testing.T) {
	src := Sources{Findings: fakeFindingCtx{fc: findingCtxWithTitle("Public load balancer")}}

	got, err := observe(context.Background(), src, TruthCase{Probe: "finding_context", SubjectID: "f-1", Field: "title"})
	require.NoError(t, err)
	assert.Equal(t, known("Public load balancer"), got)

	got, err = observe(context.Background(), src, TruthCase{Probe: "finding_dependents", SubjectID: "f-1", Field: "dependents"})
	require.NoError(t, err)
	assert.False(t, got.Known, "dependents_known false: dependents is unknown, never 0")

	got, err = observe(context.Background(), src, TruthCase{Probe: "finding_dependents", SubjectID: "f-1", Field: "dependents_known"})
	require.NoError(t, err)
	assert.Equal(t, known(false), got)
}
