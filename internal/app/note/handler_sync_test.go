package note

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

// A claim read from a repo's file shows where it came from, and the reviewer who
// accepts it chooses who sees it.
func TestConfirmHandler_SyncedClaimTakesTheReviewersAudience(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	_, err := svc.ApplyRepoContext(context.Background(), present("blob1", readFile(t, "version: 1\ndeploys:\n  - account: '111'\n")))
	require.NoError(t, err)
	n, _ := syncedBy(repo, RelationDeploysFrom, SubjectAccount)
	h := NewHandler(svc)

	confirm := func(body string) *httptest.ResponseRecorder {
		req := asUser("u2", auth.RoleAdmin)(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
		req.SetPathValue("id", n.ID)
		rec := httptest.NewRecorder()
		h.Confirm(rec, req)
		return rec
	}
	rec := confirm(`{"if_hash":"` + n.ContentHash + `","audience":["bad id"]}`)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Equal(t, StatusProposed, repo.rows[n.ID].Status)

	rec = confirm(`{"if_hash":"` + n.ContentHash + `","audience":["111"]}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got struct {
		Status   string   `json:"status"`
		Audience []string `json:"audience"`
		Origin   string   `json:"origin"`
		Anchor   string   `json:"anchor"`
		Author   string   `json:"author"`
		Kind     string   `json:"author_kind"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "confirmed", got.Status)
	require.Equal(t, []string{"111"}, got.Audience)
	require.Equal(t, "sync:github", got.Origin)
	require.Equal(t, "blob1", got.Anchor)
	require.Equal(t, "sync:github:acme/net", got.Author)
	require.Equal(t, "sync", got.Kind)
}
