//go:build integration

package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/db"
)

// overrunCollector reads one repository, then keeps going past the job's own
// deadline before it returns what it read, as the GitHub collector did under
// memory pressure: collection for 27-35 minutes against a 30-minute job.
type overrunCollector struct {
	assetID string
	job     context.Context
}

func (o overrunCollector) Collect(ctx context.Context, _ map[string]string) (collect.Result, error) {
	<-ctx.Done()
	<-o.job.Done()
	time.Sleep(50 * time.Millisecond)
	now := time.Now()
	return collect.Result{
		Assets: []asset.Asset{{ID: o.assetID, Name: "repo", Type: "github_repo", Provider: asset.ProviderGitHub,
			Metadata: map[string]string{"visibility": "private"}, DiscoveredAt: now, LastSeen: now}},
		Partial: true, BudgetOnly: true,
		ReadScopes: []string{o.assetID}, UnreadScopes: []string{"example-org/unread"},
		PartialReasons: []string{"collection stopped during the repository source scan"},
	}, nil
}

// A job timeout never discards collected work: what the collector read is
// written in the write window, the connector reads a partial success, and the
// scope it read moves to the back of the next sweep's order.
func TestSyncWorker_JobTimeoutDoesNotDiscardCollectedWork(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	ch, err := db.NewCH(ctx, chDSN, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)
	conns := connector.NewService(connector.NewPGRepo(pool), cipher)
	assets := asset.NewService(asset.NewCHRepo(ch))

	suffix := time.Now().Format("150405.000000")
	assetID := "example-org/overrun-" + suffix
	created, err := conns.Create(ctx, connector.TypeGitHub, "overrun-"+suffix,
		map[string]string{"app_id": "1", "installation_id": "2", "private_key_pem": "k"}, "")
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM connectors WHERE id = $1", created.ID)
		_ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE id = ?", assetID)
	})

	job, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	registry := collect.NewRegistry()
	registry.Register(connector.TypeGitHub, overrunCollector{assetID: assetID, job: job})
	w := &SyncWorker{connectors: conns, registry: registry, assets: assets,
		findings: finding.NewService(finding.NewCHRepo(ch)), checks: checks.Default()}
	require.NoError(t, w.Work(job, &river.Job[SyncConnectorArgs]{Args: SyncConnectorArgs{ConnectorID: created.ID}}))

	got, err := assets.Get(ctx, assetID)
	require.NoError(t, err, "the collected repository was not written")
	require.Equal(t, "repo", got.Name)
	c, err := conns.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, connector.SyncOK, c.SyncStatus, c.SyncError)
	reads, err := conns.ScopeReads(ctx, created.ID)
	require.NoError(t, err)
	require.Contains(t, reads, assetID, "the scope read was not recorded, so the next sweep reads it first again")
}
