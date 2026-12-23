package asset

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/estatescope"
)

func getLocations(t *testing.T, repo *fakeRepo, id, query string, scope []string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/assets/"+id+"/locations"+query, nil)
	req.SetPathValue("id", id)
	if scope != nil {
		s, ok := estatescope.New(scope)
		require.True(t, ok)
		req = req.WithContext(estatescope.With(req.Context(), s))
	}
	rec := httptest.NewRecorder()
	NewHandler(NewService(repo), nil).Locations(rec, req)
	return rec
}

func TestLocationsHandler_Shape(t *testing.T) {
	rec := getLocations(t, locationsFixture(), testPkgID, "", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var body LocationsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, 2, body.ImageCount)
	require.Equal(t, 1, body.RunningImageCount)
	require.Equal(t, []string{"111122223333", "444455556666"}, body.Accounts)
	require.False(t, body.Truncated)
	require.True(t, body.Images[0].OwnerKnown)
	require.False(t, body.Images[1].OwnerKnown, "no link is unknown, never a claim of no owner")
	require.Empty(t, body.Images[1].Owners)
	require.Equal(t, 2, body.Images[0].RunningCount)
	require.Equal(t, "web", body.Images[0].Running[0].Namespace)

	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	require.NotEqual(t, "null", string(raw["images"]))
	require.NotEqual(t, "null", string(raw["accounts"]))
}

func TestLocationsHandler_NoImagesIsEmptyListsNotNull(t *testing.T) {
	repo := newFakeRepo()
	repo.assets[testPkgID] = Asset{ID: testPkgID, Type: "package"}
	rec := getLocations(t, repo, testPkgID, "", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	require.JSONEq(t, `[]`, string(raw["images"]))
	require.JSONEq(t, `[]`, string(raw["accounts"]))
}

func TestLocationsHandler_ReadErrorIs503NotEmpty(t *testing.T) {
	repo := locationsFixture()
	repo.runnersErr = errors.New("clickhouse down")
	rec := getLocations(t, repo, testPkgID, "", nil)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Contains(t, rec.Header().Get("Content-Type"), "application/problem+json")
	require.NotContains(t, rec.Body.String(), `"images"`)
}

func TestLocationsHandler_Errors(t *testing.T) {
	repo := locationsFixture()
	repo.assets["bucket"] = Asset{ID: "bucket", Type: "s3_bucket"}
	require.Equal(t, http.StatusNotFound, getLocations(t, repo, "missing", "", nil).Code)
	require.Equal(t, http.StatusBadRequest, getLocations(t, repo, "bucket", "", nil).Code)
	require.Equal(t, http.StatusBadRequest, getLocations(t, repo, testPkgID, "?limit=0", nil).Code)
	require.Equal(t, http.StatusBadRequest, getLocations(t, repo, testPkgID, "?limit=x", nil).Code)
}

func TestLocationsHandler_Limit(t *testing.T) {
	rec := getLocations(t, locationsFixture(), testPkgID, "?limit=1", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var body LocationsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Len(t, body.Images, 1)
	require.True(t, body.Truncated)
}

// An account-limited credential sees only images of its accounts, and an image
// outside them reads as absent.
func TestLocationsHandler_AccountScope(t *testing.T) {
	repo := locationsFixture()

	rec := getLocations(t, repo, testPkgID, "", []string{"444455556666"})
	require.Equal(t, http.StatusOK, rec.Code)
	var body LocationsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Len(t, body.Images, 1)
	require.Equal(t, "image/sha256:bbb", body.Images[0].ID)
	require.Equal(t, []string{"444455556666"}, body.Accounts)
	require.NotContains(t, rec.Body.String(), "111122223333")
	require.False(t, body.OtherRunnersKnown)
	require.Contains(t, body.OwnersReason, "account-limited")

	require.Equal(t, http.StatusNotFound, getLocations(t, repo, "image/sha256:aaa", "", []string{"444455556666"}).Code)
}
