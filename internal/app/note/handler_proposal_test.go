package note

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// proposalHandler is a handler over a rig holding one proposal by key k1, owned by user u1.
func proposalHandler(t *testing.T) (*Handler, *proposalRig, Note) {
	t.Helper()
	r := newProposalRig()
	declare(t, r.svc, RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/declared"}`, "999")
	_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "acme/proposed"))
	require.NoError(t, err)
	var p Note
	for _, n := range r.repo.rows {
		if n.Status == StatusProposed {
			p = n
		}
	}
	return NewHandler(r.svc), r, p
}

func listProposals(h *Handler, ctx func(*http.Request) *http.Request, query string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.List(rec, ctx(httptest.NewRequest(http.MethodGet, "/api/notes?claims=proposed"+query, nil)))
	return rec
}

func asUser(id string, role auth.Role) func(*http.Request) *http.Request {
	return func(r *http.Request) *http.Request {
		return r.WithContext(auth.ContextWithUser(r.Context(), auth.User{ID: id, Email: id + "@b.example", Role: role}))
	}
}

func TestListHandler_ProposedShowsTheReviewerWhatTheProposerCannotSee(t *testing.T) {
	h, _, p := proposalHandler(t)
	rec := listProposals(h, asUser("u2", auth.RoleAdmin), "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var got []struct {
		ID          string `json:"id"`
		Status      string `json:"status"`
		Use         string `json:"use"`
		ContentHash string `json:"content_hash"`
		Body        string `json:"body"`
		Evidence    []struct{ Kind, ID string }
		ProposedBy  struct {
			CredentialID   string `json:"credential_id"`
			CredentialName string `json:"credential_name"`
			Owner          string `json:"owner"`
		} `json:"proposed_by"`
		Conflicts []struct {
			Value json.RawMessage `json:"value"`
		} `json:"conflicts"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Len(t, got, 1)
	require.Equal(t, p.ID, got[0].ID)
	require.Equal(t, "proposed", got[0].Status)
	require.Equal(t, "lead", got[0].Use)
	require.Equal(t, p.ContentHash, got[0].ContentHash)
	require.Equal(t, "name-k1", got[0].ProposedBy.CredentialName)
	require.Equal(t, "key:k1", got[0].ProposedBy.CredentialID)
	require.Equal(t, "u1@b.example", got[0].ProposedBy.Owner, "the owner, without the mcp: prefix")
	require.Len(t, got[0].Evidence, 1)
	require.Len(t, got[0].Conflicts, 1)
	require.JSONEq(t, `{"repo":"acme/declared"}`, string(got[0].Conflicts[0].Value))
}

func TestListHandler_Proposed_NonAdmin_403(t *testing.T) {
	h, _, _ := proposalHandler(t)
	for name, ctx := range map[string]func(*http.Request) *http.Request{
		"a viewer":   asUser("u3", auth.RoleViewer),
		"an analyst": asUser("u3", auth.RoleAnalyst),
		"nobody":     func(r *http.Request) *http.Request { return r },
	} {
		t.Run(name, func(t *testing.T) {
			rec := listProposals(h, ctx, "")
			require.Equal(t, http.StatusForbidden, rec.Code)
			require.NotContains(t, rec.Body.String(), "acme/proposed")
		})
	}
	t.Run("an admin's API key", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.List(rec, httptest.NewRequest(http.MethodGet, "/api/notes?claims=proposed", nil).WithContext(keyCtx()))
		require.Equal(t, http.StatusForbidden, rec.Code, "an agent cannot read what other agents proposed")
		require.NotContains(t, rec.Body.String(), "acme/proposed")
	})
	t.Run("a credential limited to some accounts", func(t *testing.T) {
		sc, _ := estatescope.New([]string{"111"})
		req := asUser("u2", auth.RoleAdmin)(httptest.NewRequest(http.MethodGet, "/api/notes?claims=proposed", nil))
		rec := httptest.NewRecorder()
		h.List(rec, req.WithContext(estatescope.With(req.Context(), sc)))
		require.Equal(t, http.StatusForbidden, rec.Code)
	})
	t.Run("paging parameters are refused", func(t *testing.T) {
		require.Equal(t, http.StatusBadRequest, listProposals(h, asUser("u2", auth.RoleAdmin), "&limit=5").Code)
	})
}

func TestListHandler_ClaimsAllOmitsProposals(t *testing.T) {
	h, _, _ := proposalHandler(t)
	rec := httptest.NewRecorder()
	h.List(rec, asUser("u3", auth.RoleViewer)(httptest.NewRequest(http.MethodGet, "/api/notes?claims=all", nil)))
	require.Equal(t, http.StatusOK, rec.Code)
	require.NotContains(t, rec.Body.String(), "acme/proposed")
	require.Contains(t, rec.Body.String(), "acme/declared")
}

func TestConfirmHandler_AcceptsAClaimByHash(t *testing.T) {
	h, r, p := proposalHandler(t)
	confirm := func(userID, body string) *httptest.ResponseRecorder {
		req := asUser(userID, auth.RoleAdmin)(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
		req.SetPathValue("id", p.ID)
		rec := httptest.NewRecorder()
		h.Confirm(rec, req)
		return rec
	}
	body := func(hash string) string { return `{"if_hash":"` + hash + `"}` }

	t.Run("without the hash", func(t *testing.T) {
		rec := confirm("u2", "")
		require.Equal(t, http.StatusBadRequest, rec.Code)
		require.Contains(t, rec.Body.String(), "if_hash")
	})
	t.Run("with a malformed body", func(t *testing.T) {
		require.Equal(t, http.StatusBadRequest, confirm("u2", "{").Code)
	})
	t.Run("with another hash", func(t *testing.T) {
		rec := confirm("u2", body(strings.Repeat("0", 64)))
		require.Equal(t, http.StatusConflict, rec.Code)
	})
	t.Run("by the owner of the proposing credential", func(t *testing.T) {
		rec := confirm("u1", body(p.ContentHash))
		require.Equal(t, http.StatusForbidden, rec.Code)
		require.Contains(t, rec.Body.String(), "you own the credential that proposed")
		require.Equal(t, StatusProposed, r.repo.rows[p.ID].Status)
	})
	t.Run("by another admin", func(t *testing.T) {
		rec := confirm("u2", body(p.ContentHash))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Equal(t, "confirmed", got["status"])
		require.Equal(t, "u2@b.example", got["confirmed_by"])
		require.NotNil(t, got["confirmed_at"])
	})
}
