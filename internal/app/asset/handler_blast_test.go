package asset

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The REST walk lists sentinels apart from assets, so every count the UI
// takes from assets is sentinel-free while the graph still has the nodes its
// edges end at.
func TestBlastRadius_SentinelsAreAField(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["role"] = Asset{ID: "role", Type: "iam_role"}
	repo.assets["sec"] = Asset{ID: "sec", Type: "secretsmanager_secret"}
	repo.edges["role"] = []Edge{
		{SrcID: "role", SrcType: "iam_role", DstID: "secret:*", DstType: "secret_wildcard", EdgeType: "accesses_secret"},
		{SrcID: "role", SrcType: "iam_role", DstID: "sec", DstType: "secretsmanager_secret", EdgeType: "accesses_secret"},
	}
	rec := blastRequest(NewHandler(NewService(repo), nil), "role", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		Assets    []struct{ ID string }           `json:"assets"`
		Sentinels []struct{ ID, Type string }     `json:"sentinels"`
		Edges     []struct{ SrcID, DstID string } `json:"edges"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	ids := make([]string, 0, len(body.Assets))
	for _, a := range body.Assets {
		ids = append(ids, a.ID)
	}
	assert.ElementsMatch(t, []string{"role", "sec"}, ids, "a sentinel is not an asset")
	require.Len(t, body.Sentinels, 1)
	assert.Equal(t, "secret:*", body.Sentinels[0].ID)
	assert.Equal(t, "secret_wildcard", body.Sentinels[0].Type)
	assert.Len(t, body.Edges, 2, "the edge to the sentinel is still drawn")
}

// An attack walk asked of a type the graph does not walk out of is a 422 that
// says why, never an empty 200.
func TestBlastRadius_AttackWalkOfUnwalkableSeedIs422(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["pkg"] = Asset{ID: "pkg", Type: "package"}
	rec := blastRequest(NewHandler(NewService(repo), nil), "pkg", "?direction=attack")
	require.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "a package has no blast radius of its own")
}
