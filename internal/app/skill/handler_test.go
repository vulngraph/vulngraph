package skill

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

// routes mounts the handler the way internal/httpsrv does: writes behind
// auth.RequireRole(admin). The session check (authH.RequireSession) is the
// router's and is covered in httpsrv.
func routes(h *Handler) *http.ServeMux {
	mux := http.NewServeMux()
	admin := func(f http.HandlerFunc) http.HandlerFunc { return auth.RequireRole(auth.RoleAdmin, f) }
	mux.HandleFunc("GET /api/skills", h.List)
	mux.HandleFunc("GET /api/skills/{name}", h.Get)
	mux.HandleFunc("POST /api/skills/preview", admin(h.Preview))
	mux.HandleFunc("POST /api/skills", admin(h.Install))
	mux.HandleFunc("PATCH /api/skills/{name}", admin(h.SetFlags))
	mux.HandleFunc("DELETE /api/skills/{name}", admin(h.Delete))
	return mux
}

func do(t *testing.T, mux *http.ServeMux, ctx context.Context, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func viewerCtx() context.Context {
	return auth.ContextWithUser(context.Background(), auth.User{ID: "u2", Email: "viewer@b.example", Role: auth.RoleViewer})
}

func installBody(t *testing.T, content, ifDigest string, enabled bool) string {
	t.Helper()
	return installBodyOver(t, content, ifDigest, "", enabled)
}

// installBodyOver is an install that replaces the revision with digest expected.
func installBodyOver(t *testing.T, content, ifDigest, expected string, enabled bool) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"content": content, "if_digest": ifDigest, "expected_digest": expected, "enabled": enabled})
	require.NoError(t, err)
	return string(b)
}

func newTestHandler(t *testing.T) (*http.ServeMux, *fakeRepo, *fakeAudit) {
	t.Helper()
	svc, repo, audit := newTestService(t)
	return routes(NewHandler(svc)), repo, audit
}

func TestInstallHandler_CreatedThenUpdatedThenUnchanged(t *testing.T) {
	mux, _, _ := newTestHandler(t)
	v1 := skillText("a-skill", "1", "old")
	v2 := skillText("a-skill", "2", "new")

	rec := do(t, mux, adminCtx(), http.MethodPost, "/api/skills", installBody(t, v1, Digest(v1), true))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "new", got["change"])
	require.Equal(t, Digest(v1), got["digest"])
	require.Equal(t, "estate", got["source"])
	require.Equal(t, true, got["enabled"])
	require.Equal(t, "admin@b.example", got["installed_by"])
	require.Contains(t, got["body"], "old")

	rec = do(t, mux, adminCtx(), http.MethodPost, "/api/skills", installBodyOver(t, v2, Digest(v2), Digest(v1), false))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "update", got["change"])
	require.EqualValues(t, 2, got["revision"])

	rec = do(t, mux, adminCtx(), http.MethodPost, "/api/skills", installBodyOver(t, v2, Digest(v2), Digest(v2), false))
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "unchanged", got["change"])
}

func TestInstallHandler_WrongIfDigest_409(t *testing.T) {
	mux, repo, _ := newTestHandler(t)
	v1 := skillText("a-skill", "1", "old")
	v2 := skillText("a-skill", "2", "new")
	require.Equal(t, http.StatusCreated, do(t, mux, adminCtx(), http.MethodPost, "/api/skills", installBody(t, v1, Digest(v1), true)).Code)

	for name, digest := range map[string]string{"missing": "", "the old content's": Digest(v1), "made up": strings.Repeat("0", 64)} {
		rec := do(t, mux, adminCtx(), http.MethodPost, "/api/skills", installBodyOver(t, v2, digest, Digest(v1), true))
		require.Equal(t, http.StatusConflict, rec.Code, name)
		require.Contains(t, rec.Body.String(), "if_digest")
	}
	require.Len(t, repo.rows, 1)

	// An admin who previewed an older revision, or saw the skill as new, is refused.
	for name, expected := range map[string]string{"saw it as new": "", "saw another revision": strings.Repeat("c", 64)} {
		rec := do(t, mux, adminCtx(), http.MethodPost, "/api/skills", installBodyOver(t, v2, Digest(v2), expected, true))
		require.Equal(t, http.StatusConflict, rec.Code, name)
		require.Contains(t, rec.Body.String(), "reviewed")
	}
	require.Len(t, repo.rows, 1)
}

func TestInstallHandler_InvalidSkill_400(t *testing.T) {
	mux, repo, _ := newTestHandler(t)
	rec := do(t, mux, adminCtx(), http.MethodPost, "/api/skills", installBody(t, "---\nname: Bad Name\n---\nx", "", true))
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "name must be")

	rec = do(t, mux, adminCtx(), http.MethodPost, "/api/skills", "not json")
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Empty(t, repo.rows)
}

func TestInstallHandler_BuiltinName_409(t *testing.T) {
	mux, _, _ := newTestHandler(t)
	c := skillText("find-fix-location", "9", "x")
	rec := do(t, mux, adminCtx(), http.MethodPost, "/api/skills", installBody(t, c, Digest(c), true))
	require.Equal(t, http.StatusConflict, rec.Code)
}

// The role gate is the router's (auth.RequireRole), and the service refuses
// an API key whatever the router does; both are 403 on every write.
func TestWriteRoutes_NonAdmin_403(t *testing.T) {
	mux, repo, audit := newTestHandler(t)
	c := skillText("a-skill", "1", "x")
	do(t, mux, adminCtx(), http.MethodPost, "/api/skills", installBody(t, c, Digest(c), true))
	n := len(audit.rows)

	writes := []struct{ method, path, body string }{
		{http.MethodPost, "/api/skills/preview", `{"content":"x"}`},
		{http.MethodPost, "/api/skills", installBody(t, skillText("b-skill", "1", "x"), "", true)},
		{http.MethodPatch, "/api/skills/a-skill", `{"enabled":false}`},
		{http.MethodDelete, "/api/skills/a-skill", ""},
	}
	for _, w := range writes {
		rec := do(t, mux, viewerCtx(), w.method, w.path, w.body)
		require.Equal(t, http.StatusForbidden, rec.Code, "viewer: %s %s", w.method, w.path)
	}
	require.Len(t, repo.rows, 1)
	require.True(t, repo.rows[0].Enabled)
	require.Len(t, audit.rows, n)
}

func TestWriteRoutes_APIKey_403(t *testing.T) {
	mux, repo, audit := newTestHandler(t)
	c := skillText("a-skill", "1", "x")
	do(t, mux, adminCtx(), http.MethodPost, "/api/skills", installBody(t, c, Digest(c), true))
	n := len(audit.rows)

	writes := []struct{ method, path, body string }{
		{http.MethodPost, "/api/skills/preview", `{"content":"x"}`},
		{http.MethodPost, "/api/skills", installBody(t, skillText("b-skill", "1", "x"), "", true)},
		{http.MethodPatch, "/api/skills/a-skill", `{"enabled":false}`},
		{http.MethodDelete, "/api/skills/a-skill", ""},
	}
	for _, w := range writes {
		// An admin's key: the role passes, the key itself is refused.
		rec := do(t, mux, keyCtx(), w.method, w.path, w.body)
		require.Equal(t, http.StatusForbidden, rec.Code, "api key: %s %s", w.method, w.path)
		require.Contains(t, rec.Body.String(), "signed-in session")
	}
	require.Len(t, repo.rows, 1)
	require.True(t, repo.rows[0].Enabled)
	require.Len(t, audit.rows, n)
}

func TestReadRoutes_AnySignedInUser(t *testing.T) {
	mux, _, _ := newTestHandler(t)
	c := skillText("a-skill", "1", "the body")
	do(t, mux, adminCtx(), http.MethodPost, "/api/skills", installBody(t, c, Digest(c), false))

	rec := do(t, mux, viewerCtx(), http.MethodGet, "/api/skills", "")
	require.Equal(t, http.StatusOK, rec.Code)
	var list []map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Len(t, list, 3, "the built-ins and the installed skill, disabled included")
	for _, s := range list {
		require.NotContains(t, s, "body", "the list carries no body")
	}

	rec = do(t, mux, viewerCtx(), http.MethodGet, "/api/skills/a-skill", "")
	require.Equal(t, http.StatusOK, rec.Code)
	var one map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &one))
	require.Contains(t, one["body"], "the body")
	require.Len(t, one["versions"], 1)

	require.Equal(t, http.StatusNotFound, do(t, mux, viewerCtx(), http.MethodGet, "/api/skills/nope", "").Code)
	require.Equal(t, http.StatusNotFound, do(t, mux, viewerCtx(), http.MethodGet, "/api/skills/Bad%20Name", "").Code)
}

func TestPreviewHandler(t *testing.T) {
	mux, repo, _ := newTestHandler(t)
	c := skillText("a-skill", "1", "x")
	body, err := json.Marshal(map[string]any{"content": c})
	require.NoError(t, err)

	rec := do(t, mux, adminCtx(), http.MethodPost, "/api/skills/preview", string(body))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "new", got["change"])
	require.Equal(t, Digest(c), got["digest"])
	require.Empty(t, repo.rows)
}

func TestSetFlagsAndDeleteHandlers(t *testing.T) {
	mux, _, audit := newTestHandler(t)
	c := skillText("a-skill", "1", "x")
	do(t, mux, adminCtx(), http.MethodPost, "/api/skills", installBody(t, c, Digest(c), false))

	rec := do(t, mux, adminCtx(), http.MethodPatch, "/api/skills/a-skill", `{"enabled":true,"required":true,"if_digest":"`+Digest(c)+`"}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, true, got["enabled"])
	require.Equal(t, true, got["required"])

	require.Equal(t, http.StatusBadRequest, do(t, mux, adminCtx(), http.MethodPatch, "/api/skills/a-skill", `{}`).Code)
	require.Equal(t, http.StatusNotFound, do(t, mux, adminCtx(), http.MethodPatch, "/api/skills/nope", `{"enabled":true,"if_digest":"x"}`).Code)
	require.Equal(t, http.StatusConflict, do(t, mux, adminCtx(), http.MethodPatch, "/api/skills/a-skill", `{"enabled":true}`).Code, "turning on needs the reviewed digest")
	require.Equal(t, http.StatusConflict, do(t, mux, adminCtx(), http.MethodPatch, "/api/skills/a-skill", `{"required":false,"enabled":true,"if_digest":"`+strings.Repeat("d", 64)+`"}`).Code, "a digest that is not the latest revision")
	require.Equal(t, http.StatusConflict, do(t, mux, adminCtx(), http.MethodPatch, "/api/skills/find-fix-location", `{"enabled":false}`).Code)

	require.Equal(t, http.StatusNoContent, do(t, mux, adminCtx(), http.MethodDelete, "/api/skills/a-skill", "").Code)
	require.Equal(t, http.StatusNotFound, do(t, mux, adminCtx(), http.MethodDelete, "/api/skills/a-skill", "").Code)
	require.Equal(t, http.StatusConflict, do(t, mux, adminCtx(), http.MethodDelete, "/api/skills/find-fix-location", "").Code)
	require.Equal(t, []string{AuditActionInstall, AuditActionEnable, AuditActionRequire, AuditActionDelete}, audit.actions())
}
