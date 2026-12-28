//go:build integration

package identity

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

// The census's uncollected roles agree with the blast walk's floor: a role a
// live workload declares in exec_role, or a live workload edge points at, and
// that the inventory does not hold, is counted once; a collected role (with or
// without a path), a GCP service account, and a pod past its liveness window
// are not. The count is global, so the test measures what its own rows add,
// on an isolated migrated ClickHouse.
func TestCHRepo_RolesReferencedNotCollected(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx := context.Background()
	ch, err := db.NewCH(ctx, dsn, 4)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)
	count := func() int {
		var n int
		require.NoError(t, repo.scanCount(ctx, identityRolesReferencedNotCollected, &n))
		return n
	}
	before := count()

	acct := fmt.Sprintf("%012d", time.Now().UnixNano()%1_000_000_000_000)
	p := "it-" + acct + "-"
	role := func(name string) string { return "arn:aws:iam::" + acct + ":role/" + name }
	now := time.Now().UTC().Truncate(time.Second)
	stale := now.Add(-100 * time.Hour)
	runsAs := func(id, typ, execRole string, seen time.Time) asset.Asset {
		return asset.Asset{ID: p + id, Name: id, Type: typ, Provider: asset.ProviderAWS, AccountID: acct,
			Metadata: map[string]string{asset.MetaExecRole: execRole}, DiscoveredAt: seen, LastSeen: seen}
	}
	assets := []asset.Asset{
		{ID: role("collected"), Name: "collected", Type: "iam_role", Provider: asset.ProviderAWS, AccountID: acct, DiscoveredAt: now, LastSeen: now},
		{ID: role("service-role/with-path"), Name: "with-path", Type: "iam_role", Provider: asset.ProviderAWS, AccountID: acct, DiscoveredAt: now, LastSeen: now},
		runsAs("fn-collected", "lambda_function", role("collected"), now),
		runsAs("fn-path", "lambda_function", role("service-role/with-path"), now),
		runsAs("fn-missing", "lambda_function", role("forwarder"), now),
		runsAs("pod-irsa", "k8s_pod", role("irsa"), now),
		runsAs("sa-irsa", "k8s_service_account", role("irsa"), now),
		runsAs("pod-stale", "k8s_pod", role("stale-pod-role"), stale),
		runsAs("gcf", "cloud_function", "serviceAccount:app@example-project.iam.gserviceaccount.com", now),
		{ID: p + "org/app", Name: "org/app", Type: "github_repo", Provider: "github", DiscoveredAt: now, LastSeen: now},
	}
	edges := []asset.Edge{
		{SrcID: p + "sa-irsa", SrcType: "k8s_service_account", DstID: role("irsa"), DstType: "iam_role", EdgeType: "federated_access"},
		{SrcID: p + "org/app", SrcType: "github_repo", DstID: role("deploy"), DstType: "iam_role", EdgeType: "federated_access"},
	}
	require.NoError(t, asset.NewService(asset.NewCHRepo(ch)).Ingest(ctx, assets, edges))
	t.Cleanup(func() {
		_ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE account_id = ? OR id LIKE ? SETTINGS mutations_sync=1", acct, p+"%")
		_ = ch.Exec(ctx, "ALTER TABLE graph_edges DELETE WHERE src_id LIKE ? SETTINGS mutations_sync=1", p+"%")
	})

	// forwarder (a Lambda's declaration), irsa (a pod, its service account
	// and an edge: once), deploy (a federated edge).
	require.Equal(t, 3, count()-before)
}
