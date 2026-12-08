package note

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

func newTestHandler() (*Handler, *fakeRepo, *fakeAuditor) {
	repo := newFakeRepo()
	svc, audit := clockedService(repo)
	return NewHandler(svc), repo, audit
}

// authed attaches an admin user, mirroring RequireAuth in production. The
// author is read from the session, never the body.
func authed(r *http.Request) *http.Request {
	ctx := auth.ContextWithUser(r.Context(), auth.User{ID: "u1", Email: "admin@b.example", Role: auth.RoleAdmin})
	return r.WithContext(ctx)
}

const validExpiry = "2026-11-01T00:00:00Z" // 31 days after testNow

func addBody(body string) string {
	return `{"subject_kind":"asset","subject_id":"a-1","body":"` + body + `","expires_at":"` + validExpiry + `"}`
}

func doAdd(h *Handler, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.Add(rec, authed(httptest.NewRequest(http.MethodPost, "/api/notes", strings.NewReader(body))))
	return rec
}

func TestAddHandler_Created(t *testing.T) {
	h, repo, _ := newTestHandler()
	rec := doAdd(h, addBody("public on purpose"))

	require.Equal(t, http.StatusCreated, rec.Code)
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "asset", got["subject_kind"])
	require.Equal(t, "a-1", got["subject_id"])
	require.Equal(t, "public on purpose", got["body"])
	require.Equal(t, "admin@b.example", got["author"], "author comes from the session")
	require.Equal(t, "person", got["author_kind"])
	require.Equal(t, "confirmed", got["status"])
	require.Equal(t, validExpiry, got["expires_at"])
	require.Nil(t, got["confirmed_at"])
	require.Len(t, repo.rows, 1)
}

func TestAddHandler_OnAPIKeyIsProposed(t *testing.T) {
	h, _, _ := newTestHandler()
	req := httptest.NewRequest(http.MethodPost, "/api/notes", strings.NewReader(addBody("x")))
	req = req.WithContext(keyCtx())
	rec := httptest.NewRecorder()
	h.Add(rec, req)

	require.Equal(t, http.StatusCreated, rec.Code)
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "proposed", got["status"])
	require.Equal(t, "agent", got["author_kind"])
}

func TestAddHandler_Errors(t *testing.T) {
	cases := []struct {
		name   string
		body   string
		status int
		detail string
	}{
		{"not json", `not json`, http.StatusBadRequest, "request body must be JSON"},
		{"bad kind", `{"subject_kind":"user","subject_id":"a","body":"x","expires_at":"` + validExpiry + `"}`, http.StatusBadRequest, "subject_kind"},
		{"missing subject", `{"subject_kind":"asset","body":"x","expires_at":"` + validExpiry + `"}`, http.StatusBadRequest, "subject_id is required"},
		{"subject too long", `{"subject_kind":"asset","subject_id":"` + strings.Repeat("a", MaxSubjectIDBytes+1) + `","body":"x","expires_at":"` + validExpiry + `"}`, http.StatusBadRequest, "512 bytes"},
		{"empty body", addBody("  "), http.StatusBadRequest, "body is required"},
		{"body too long", addBody(strings.Repeat("a", MaxBodyRunes+1)), http.StatusBadRequest, "2000"},
		{"missing expiry", `{"subject_kind":"asset","subject_id":"a","body":"x"}`, http.StatusBadRequest, "expires_at is required"},
		{"past expiry", `{"subject_kind":"asset","subject_id":"a","body":"x","expires_at":"2026-01-01T00:00:00Z"}`, http.StatusBadRequest, "in the future"},
		{"too far", `{"subject_kind":"asset","subject_id":"a","body":"x","expires_at":"2028-01-01T00:00:00Z"}`, http.StatusBadRequest, "365 days"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, repo, _ := newTestHandler()
			rec := doAdd(h, tc.body)
			require.Equal(t, tc.status, rec.Code)
			require.Contains(t, rec.Body.String(), tc.detail)
			require.Empty(t, repo.rows)
		})
	}
}

func TestAddHandler_APIKeyExpiryCap_400(t *testing.T) {
	h, repo, _ := newTestHandler()
	body := `{"subject_kind":"asset","subject_id":"a","body":"x","expires_at":"2027-01-01T00:00:00Z"}`
	req := httptest.NewRequest(http.MethodPost, "/api/notes", strings.NewReader(body)).WithContext(keyCtx())
	rec := httptest.NewRecorder()
	h.Add(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "30 days")
	require.Empty(t, repo.rows)
}

func TestAddHandler_CapReached_409(t *testing.T) {
	h, _, _ := newTestHandler()
	for i := 0; i < MaxActivePerSubject; i++ {
		require.Equal(t, http.StatusCreated, doAdd(h, addBody("n")).Code)
	}
	rec := doAdd(h, addBody("one too many"))
	require.Equal(t, http.StatusConflict, rec.Code)
}

func TestListHandler(t *testing.T) {
	h, _, _ := newTestHandler()
	require.Equal(t, http.StatusCreated, doAdd(h, addBody("first")).Code)
	require.Equal(t, http.StatusCreated, doAdd(h, addBody("second")).Code)

	rec := httptest.NewRecorder()
	h.List(rec, httptest.NewRequest(http.MethodGet, "/api/notes?subject_kind=asset&subject_id=a-1", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var got []map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Len(t, got, 2)
	require.Equal(t, "second", got[0]["body"], "newest first")

	rec = httptest.NewRecorder()
	h.List(rec, httptest.NewRequest(http.MethodGet, "/api/notes?subject_kind=asset&subject_id=other", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `[]`, rec.Body.String(), "no notes is an empty array, not null")
}

func TestListHandler_BadQuery_400(t *testing.T) {
	h, _, _ := newTestHandler()
	for _, url := range []string{"/api/notes", "/api/notes?subject_kind=asset", "/api/notes?subject_kind=x&subject_id=a",
		"/api/notes?subject_kind=asset&subject_id=" + strings.Repeat("a", MaxSubjectIDBytes+1),
		"/api/notes?subject_kind=asset&subject_id=a%00b", "/api/notes?subject_kind=asset&subject_id=a%ffb"} {
		rec := httptest.NewRecorder()
		h.List(rec, httptest.NewRequest(http.MethodGet, url, nil))
		require.Equal(t, http.StatusBadRequest, rec.Code, url)
	}
}

func TestConfirmHandler(t *testing.T) {
	h, _, _ := newTestHandler()
	req := httptest.NewRequest(http.MethodPost, "/api/notes", strings.NewReader(addBody("x"))).WithContext(keyCtx())
	rec := httptest.NewRecorder()
	h.Add(rec, req)
	var created map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	id, _ := created["id"].(string)

	confirm := func(r *http.Request, id string) *httptest.ResponseRecorder {
		r.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		h.Confirm(rec, r)
		return rec
	}

	t.Run("an API key is refused", func(t *testing.T) {
		rec := confirm(httptest.NewRequest(http.MethodPost, "/", nil).WithContext(keyCtx()), id)
		require.Equal(t, http.StatusForbidden, rec.Code)
	})
	t.Run("a session confirms", func(t *testing.T) {
		rec := confirm(authed(httptest.NewRequest(http.MethodPost, "/", nil)), id)
		require.Equal(t, http.StatusOK, rec.Code)
		var got map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Equal(t, "confirmed", got["status"])
		require.Equal(t, "admin@b.example", got["confirmed_by"])
		require.NotNil(t, got["confirmed_at"])
		require.Equal(t, "agent", got["author_kind"])
	})
	t.Run("unknown", func(t *testing.T) {
		rec := confirm(authed(httptest.NewRequest(http.MethodPost, "/", nil)), "00000000-0000-0000-0000-999999999999")
		require.Equal(t, http.StatusNotFound, rec.Code)
	})
}

func TestDeleteHandler(t *testing.T) {
	h, repo, _ := newTestHandler()
	rec := doAdd(h, addBody("x"))
	var created map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	id, _ := created["id"].(string)

	del := func(id string) *httptest.ResponseRecorder {
		r := authed(httptest.NewRequest(http.MethodDelete, "/", nil))
		r.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		h.Delete(rec, r)
		return rec
	}
	require.Equal(t, http.StatusNoContent, del(id).Code)
	require.Empty(t, repo.rows)
	require.Equal(t, http.StatusNotFound, del(id).Code)
	require.Equal(t, http.StatusNotFound, del("nope").Code)
}
