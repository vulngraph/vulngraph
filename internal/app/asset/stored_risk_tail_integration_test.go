//go:build integration

package asset_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/loadset"
	"github.com/vulngraph/vulngraph/internal/app/loadset/loadsettest"
	"github.com/vulngraph/vulngraph/internal/db"
)

// The risk order's tail is read in stored-risk order against real ClickHouse:
// highest published finding risk first, an asset with none last, paged by
// offset, on both key sources (the type-pruned FINAL read and the argMax
// group a filter off the sort key uses). Before, it came back in last_seen
// and id order, scored and unscored rows interleaved.
func TestStoredRiskTailOrder(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	defer ch.Close()
	repo := asset.NewCHRepo(ch)
	svc := asset.NewService(repo).WithLoadSetMarker(loadset.NewService(loadsettest.NewRepo()))

	prefix := "stored-risk-" + uuid.NewString() + "-"
	typ := "container_image"
	const account = "111111111111"
	defer func() {
		require.NoError(t, ch.Exec(context.Background(), "DELETE FROM assets WHERE startsWith(id,?) SETTINGS mutations_sync=1", prefix))
	}()
	now := time.Now().UTC().Truncate(time.Millisecond)
	// Newest first by last_seen would list them unknown, low, none, high.
	ids := map[string]time.Duration{"unknown-new": 0, "low": time.Second, "unscored-old": 3 * time.Second, "high": 2 * time.Second}
	var assets []asset.Asset
	for name, age := range ids {
		seen := now.Add(-age)
		assets = append(assets, asset.Asset{ID: prefix + name, Name: name, Type: typ, Provider: asset.ProviderAWS,
			AccountID: account, DiscoveredAt: seen, LastSeen: seen})
	}
	require.NoError(t, svc.Ingest(ctx, assets, nil))
	v, err := repo.BeginDerivedUpdate(ctx)
	require.NoError(t, err)
	require.NoError(t, svc.PublishFindingRisk(ctx, v, map[string]uint8{prefix + "high": 30, prefix + "low": 14}))

	for _, tc := range []struct {
		name string
		f    asset.Filter
	}{
		{"type-pruned key read", asset.Filter{Type: typ, Search: prefix}},
		{"argMax key read", asset.Filter{Type: typ, Search: prefix, Accounts: []string{account}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.f
			f.Sort, f.Limit = asset.SortStoredRisk, 2
			first, err := repo.List(ctx, f)
			require.NoError(t, err)
			f.Cursor = "2"
			second, err := repo.List(ctx, f)
			require.NoError(t, err)
			var got []string
			for _, a := range append(first, second...) {
				got = append(got, a.Name)
			}
			require.Equal(t, []string{"high", "low", "unknown-new", "unscored-old"}, got,
				"published risk highest first; no published risk last, newest first among them")
		})
	}
}
