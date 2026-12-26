//go:build integration

package jobs

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/db"
)

// findingCollector returns its assets and one provider finding on them.
type findingCollector struct{ assets []asset.Asset }

func (c *findingCollector) Collect(context.Context, map[string]string) (collect.Result, error) {
	r := collect.Result{Assets: append([]asset.Asset(nil), c.assets...)}
	for i := range r.Assets {
		r.Assets[i].LastSeen, r.Assets[i].DiscoveredAt = time.Now(), time.Now()
	}
	a := r.Assets[0]
	r.Findings = []finding.Finding{{ID: a.ID + "-f", ResourceID: a.ID, ResourceType: a.Type, Source: "fixture",
		Type: "exposure", Severity: finding.SeverityHigh, Title: "fixture finding"}}
	return r, nil
}

// A sync whose inventory write landed and whose finding write then failed
// records the assets new to it in the connector's hashes, with no content
// hash: without the row a later complete listing can never retire them. The
// next good sync stores their real hash as a first write.
func TestSyncWork_FailedAfterIngestRecordsItsNewAssets(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" || os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires isolated migrated databases")
	}
	ctx := t.Context()
	pool, err := db.NewPool(ctx, os.Getenv("TEST_DATABASE_URL"), db.MaxConnsWorker)
	require.NoError(t, err)
	defer pool.Close()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 0)
	require.NoError(t, err)
	defer ch.Close()
	// The findings store's connection is closed, so the finding write fails
	// after the inventory write has landed.
	deadCH, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 0)
	require.NoError(t, err)
	require.NoError(t, deadCH.Close())

	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)
	conns := connector.NewService(connector.NewPGRepo(pool), cipher)
	inv := asset.NewService(asset.NewCHRepo(ch))
	c, err := conns.Create(ctx, connector.TypeAzure, "landed-"+uuid.NewString(), map[string]string{"subscription_id": "subscription"}, "")
	require.NoError(t, err)
	id := c.ID + "-vm"
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM connectors WHERE id=$1", c.ID)
		_ = ch.Exec(context.Background(), "DELETE FROM assets WHERE id=? SETTINGS mutations_sync=1", id)
		_ = ch.Exec(context.Background(), "DELETE FROM findings WHERE resource_id=? SETTINGS mutations_sync=1", id)
	})
	producer := &findingCollector{assets: []asset.Asset{{ID: id, Name: id, Type: "azure_vm", Provider: asset.ProviderAzure, Region: "westeurope"}}}
	registry := collect.NewRegistry()
	registry.Register(connector.TypeAzure, producer)
	job := &river.Job[SyncConnectorArgs]{Args: SyncConnectorArgs{ConnectorID: c.ID}}

	failing := &SyncWorker{connectors: conns, registry: registry, assets: inv, findings: finding.NewService(finding.NewCHRepo(deadCH)), checks: checks.Default()}
	require.Error(t, failing.Work(ctx, job))
	hashes, err := conns.GetAssetHashes(ctx, c.ID)
	require.NoError(t, err)
	require.Contains(t, hashes, id, "the asset the failed sync wrote has no hash row")
	require.Empty(t, hashes[id].Hash, "the next sync must still check it")
	require.Equal(t, "azure_vm", hashes[id].AssetType)

	good := &SyncWorker{connectors: conns, registry: registry, assets: inv, findings: finding.NewService(finding.NewCHRepo(ch)), checks: checks.Default()}
	require.NoError(t, good.Work(ctx, job))
	hashes, err = conns.GetAssetHashes(ctx, c.ID)
	require.NoError(t, err)
	require.NotEmpty(t, hashes[id].Hash)
	var changes int
	require.NoError(t, pool.QueryRow(ctx, "SELECT change_count FROM connector_asset_hashes WHERE connector_id=$1 AND asset_id=$2", c.ID, id).Scan(&changes))
	require.Zero(t, changes, "the first real hash is the asset's first write, so drift reads it as new")
}
