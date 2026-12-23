//go:build integration

package respond

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/db"
)

func TestRepositoryDeploymentBoundedClickHouseReads(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx := t.Context()
	ch, err := db.NewCH(ctx, dsn, 4)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	prefix := fmt.Sprintf("repo-deploy-%d/", time.Now().UnixNano())
	t.Cleanup(func() {
		require.NoError(t, ch.Exec(context.Background(), "ALTER TABLE graph_edges DELETE WHERE startsWith(src_id, ?) SETTINGS mutations_sync=1", prefix))
	})
	pkg := prefix + "package"
	exec := func(q string, args ...any) { require.NoError(t, ch.Exec(ctx, q, args...)) }
	// All ten repositories deploy to the same twenty workloads. A duplicate
	// physical observation and expired links must neither count nor trip either cap.
	exec(`INSERT INTO graph_edges(src_id,src_type,dst_id,dst_type,edge_type,synced_at)
		SELECT concat(?, toString(number)), 'github_repo', ?, 'package', 'depends_on', now() FROM numbers(?)`, prefix, pkg, maxRepos)
	exec(`INSERT INTO graph_edges(src_id,src_type,dst_id,dst_type,edge_type,synced_at)
		SELECT concat(?,toString(intDiv(number,?))), 'github_repo', concat(?, 'w', toString(number % ?)), 'k8s_pod', 'deploys_to', now()
		FROM numbers(?)`, prefix, maxWorkloads, prefix, maxWorkloads, maxRepos*maxWorkloads)
	exec(`INSERT INTO graph_edges(src_id,src_type,dst_id,dst_type,edge_type,synced_at) VALUES
		(?,'github_repo',?,'k8s_pod','deploys_to',now()-1),
		(?,'github_repo',?,'k8s_pod','deploys_to',now()-INTERVAL 3 DAY),
		(?,'github_repo',?,'package','depends_on',now()-INTERVAL 3 DAY)`,
		prefix+"0", prefix+"w0", prefix+"0", prefix+"old", prefix+"old", pkg)
	s := packSvc().WithRepositoryLineage(fullSBOMCoverage{asset.NewService(asset.NewCHRepo(ch))})
	sc := s.buildSupplyChainPath(ctx, pkg)
	require.Equal(t, LineageComplete, sc.RepoRead)
	require.Equal(t, LineageComplete, sc.WorkloadRead)
	require.Len(t, sc.RepoIDs, maxRepos)
	require.Len(t, sc.Workloads, maxWorkloads)
	// Every possible repository sample still links to all 21 distinct workloads.
	exec(`INSERT INTO graph_edges(src_id,src_type,dst_id,dst_type,edge_type,synced_at)
		SELECT concat(?,toString(number)), 'github_repo', ?, 'k8s_pod', 'deploys_to', now() FROM numbers(?)`, prefix, prefix+"extra", maxRepos)
	exec(`INSERT INTO graph_edges(src_id,src_type,dst_id,dst_type,edge_type,synced_at)
		VALUES (?,'github_repo',?,'package','depends_on',now())`, prefix+"extra", pkg)
	sc = s.buildSupplyChainPath(ctx, pkg)
	require.Equal(t, LineageTruncated, sc.RepoRead)
	require.Equal(t, LineageTruncated, sc.WorkloadRead)
	require.Len(t, sc.RepoIDs, maxRepos)
	require.Len(t, sc.Workloads, maxWorkloads)
}

// fullSBOMCoverage reads the edges from ClickHouse but reports every repository
// SBOM read. Coverage is estate-wide, so this test cannot seed it without
// racing other tests on the shared database, and it is about bounded edge
// reads, not coverage (TestRepositoryLineage* covers that).
type fullSBOMCoverage struct{ *asset.Service }

func (fullSBOMCoverage) RepoSBOMCoverage(context.Context) (asset.RepoSBOMCoverage, error) {
	return asset.RepoSBOMCoverage{Read: 1}, nil
}
