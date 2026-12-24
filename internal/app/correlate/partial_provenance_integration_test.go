//go:build integration

package correlate

import (
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/db"
)

// On ClickHouse, a partial correlate that re-derives a merged link from one
// producer leaves the row the argMax read returns with both provenances: the
// ReplacingMergeTree key (src_id, edge_type, dst_id) holds one row per link,
// so the newest write is the only one that counts.
func TestPartialCorrelateKeepsMergedProvenanceOnClickHouse(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx := t.Context()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	defer ch.Close()
	repo := asset.NewCHRepo(ch)

	repoID := "acme/api-" + uuid.NewString()
	role := "arn:aws:iam::1:role/deploy-" + uuid.NewString()
	defer func() {
		require.NoError(t, ch.Exec(ctx, "DELETE FROM graph_edges WHERE src_id=? SETTINGS mutations_sync=1", repoID))
	}()
	rows := []asset.Asset{
		githubTrustRole(role, `,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:`+repoID+`:ref:refs/heads/main"}}`),
		{ID: repoID, Type: "github_repo", Name: "api"},
		declaredCIAccessAsset(repoID, "aws", ".github/workflows/deploy.yml", map[string]string{"target_arn": role, "account_id": "1"}),
	}
	svc := NewService(fakeLoader{assets: rows, byID: true}, asset.NewService(repo), []Rule{FederationTrust{}, &CIAccess{}})

	link := func() map[string]string {
		t.Helper()
		stored, err := repo.EdgesOutBatch(ctx, []string{repoID}, EdgeFederatedAccess)
		require.NoError(t, err)
		require.Len(t, stored, 1)
		require.Equal(t, role, stored[0].DstID)
		return stored[0].Properties
	}
	_, err = svc.Correlate(ctx)
	require.NoError(t, err)
	require.Equal(t, "gh_workflow+trust_policy", link()["provenance"])

	_, err = svc.PartialCorrelate(ctx, []string{repoID})
	require.NoError(t, err)
	got := link()
	require.Equal(t, "gh_workflow+trust_policy", got["provenance"], "the repo-only partial kept the workflow's evidence")
	require.Equal(t, ".github/workflows/deploy.yml", got["workflow_path"])
}
