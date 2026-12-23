//go:build integration

package asset

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
)

func TestListRuntimeAssetsAndHighWaters(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx := context.Background()
	ch, err := db.NewCH(ctx, dsn, 4)
	require.NoError(t, err)
	defer ch.Close()
	repo := NewCHRepo(ch)

	prefix := fmt.Sprintf("rt-%d-", time.Now().UnixNano())
	defer func() {
		require.NoError(t, ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE startsWith(id,?) SETTINGS mutations_sync=1", prefix))
	}()
	now := time.Now().UTC().Truncate(time.Second)
	meta := func(connector, pkg string) map[string]string {
		m := map[string]string{"prov_connector_id": connector}
		if pkg != "" {
			m["package_type"] = pkg
		}
		return m
	}
	asset := func(id, typ, account string, md map[string]string, seen time.Time) Asset {
		return Asset{ID: prefix + id, Name: id, Type: typ, Provider: ProviderAWS, AccountID: account, Metadata: md, DiscoveredAt: seen, LastSeen: seen}
	}
	want := []string{"eks", "ecs", "lambda-image", "lambda-unset"}
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{
		asset("eks", "eks_cluster", "111", meta("conn-a", ""), now),
		asset("ecs", "ecs_cluster", "111", meta("conn-a", ""), now),
		asset("lambda-image", "lambda_function", "111", meta("conn-a", "Image"), now),
		asset("lambda-unset", "lambda_function", "111", meta("conn-a", ""), now),
		asset("lambda-zip", "lambda_function", "111", meta("conn-a", "Zip"), now),
		asset("vm", "ec2_instance", "111", meta("conn-a", ""), now),
		// An account's second connector, long unseen.
		asset("eks-b", "eks_cluster", "222", meta("conn-b", ""), now.Add(-30*24*time.Hour)),
	}))
	// The same id re-collected under another type: only its current version counts.
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{asset("retyped", "eks_cluster", "111", meta("conn-a", ""), now)}))
	time.Sleep(1100 * time.Millisecond)
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{asset("retyped", "ec2_instance", "111", meta("conn-a", ""), now.Add(2*time.Second))}))

	ours := func(as []Asset) map[string]bool {
		got := map[string]bool{}
		for _, a := range as {
			if len(a.ID) > len(prefix) && a.ID[:len(prefix)] == prefix {
				got[a.ID[len(prefix):]] = true
			}
		}
		return got
	}
	all, truncated, err := repo.ListRuntimeAssets(ctx, inventoryLimit)
	require.NoError(t, err)
	require.False(t, truncated)
	got := ours(all)
	for _, id := range append(want, "eks-b") {
		require.True(t, got[id], "%s is a runtime", id)
	}
	for _, id := range []string{"lambda-zip", "vm", "retyped"} {
		require.False(t, got[id], "%s is not a runtime: zip Lambda, other type, or retyped away", id)
	}

	// limit+1 proves truncation: asking for one fewer than exist cuts, asking for all does not.
	total := len(all)
	cut, truncated, err := repo.ListRuntimeAssets(ctx, total-1)
	require.NoError(t, err)
	require.True(t, truncated)
	require.Len(t, cut, total-1)
	whole, truncated, err := repo.ListRuntimeAssets(ctx, total)
	require.NoError(t, err)
	require.False(t, truncated)
	require.Len(t, whole, total)

	// Each scope's newest sighting is its own: conn-b's old cluster does not
	// ride on conn-a's fresh ones.
	hw, err := repo.RuntimeHighWaters(ctx)
	require.NoError(t, err)
	a := hw[RuntimeScope{Type: "eks_cluster", ConnectorID: "conn-a", AccountID: "111"}]
	b := hw[RuntimeScope{Type: "eks_cluster", ConnectorID: "conn-b", AccountID: "222"}]
	require.WithinDuration(t, now, a, time.Second)
	require.WithinDuration(t, now.Add(-30*24*time.Hour), b, time.Second)
	zip := hw[RuntimeScope{Type: "lambda_function", ConnectorID: "conn-a", AccountID: "111"}]
	require.WithinDuration(t, now, zip, time.Second, "a zip function still dates its scope")
	require.NotContains(t, hw, RuntimeScope{Type: "ec2_instance", ConnectorID: "conn-a", AccountID: "111"})
}
