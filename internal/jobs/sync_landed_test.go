package jobs

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
)

type fakeHashWriter struct {
	ctxErr  error
	entries []connector.AssetHashEntry
}

func (f *fakeHashWriter) UpsertAssetHashEntries(ctx context.Context, _ string, entries []connector.AssetHashEntry) error {
	f.ctxErr = ctx.Err()
	f.entries = append(f.entries, entries...)
	return nil
}

// A sync whose inventory write landed and which then failed (live: a deploy's
// shutdown during the checks left launch templates and volumes in ClickHouse
// with no hash row) records the new assets anyway, so their absence from a
// later complete listing retires them instead of leaving ghosts until the TTL.
func TestRecordLandedAssets_NewAssetsOfAFailedSyncCanBeRetired(t *testing.T) {
	stored := map[string]connector.StoredAssetHash{"lt-old": {Hash: "h", AssetType: "launch_template", Region: "us-east-2", AccountID: "123456789012"}}
	collected := []asset.Asset{
		{ID: "lt-old", Type: "launch_template", Region: "us-east-2", AccountID: "123456789012"},
		{ID: "lt-new", Type: "launch_template", Region: "us-east-2", AccountID: "123456789012", Name: "karpenter"},
	}
	landed := newAssets(collected, stored)
	require.Len(t, landed, 1)
	require.Equal(t, "lt-new", landed[0].ID)
	require.Nil(t, newAssets(collected, nil), "an unread stored set makes every asset look new")

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the sync failed because the worker is shutting down
	w := &fakeHashWriter{}
	recordLandedAssets(ctx, w, "c-1", landed)
	require.NoError(t, w.ctxErr, "the hash write ran on the cancelled context")
	require.Len(t, w.entries, 1)
	e := w.entries[0]
	require.Equal(t, "launch_template", e.AssetType)
	require.Equal(t, "us-east-2", e.Region)
	require.Equal(t, "123456789012", e.AccountID)
	require.NotEqual(t, asset.ContentHash(landed[0]), e.Hash, "the next sweep must still run the asset's checks")

	// A later complete listing that no longer returns it makes it a candidate.
	stored["lt-new"] = connector.StoredAssetHash{Hash: e.Hash, AssetType: e.AssetType, Region: e.Region, AccountID: e.AccountID}
	covered := map[coverageKey]bool{{account: "123456789012", region: "us-east-2", typ: "launch_template"}: true}
	decision := findDeletedAssets(stored, collected[:1], covered)
	require.Equal(t, []string{"lt-new"}, decision.Deleted)
}
