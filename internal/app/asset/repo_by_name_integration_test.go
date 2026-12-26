//go:build integration

package asset

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// FindByExactName answers from each asset's latest row: an asset renamed away
// no longer matches through its stale row, a declaration sharing the name is
// not inventory, and a role that stopped being collected still resolves.
func TestCHRepo_FindByExactNameLatestRow(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	p := "it-byname-" + time.Now().Format("150405.000000") + "-"
	name := p + "deploy"
	t.Cleanup(func() { _ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE startsWith(id, ?)", p) })
	stamp := time.Now().Add(-time.Hour).Truncate(time.Second)
	repo.clock = func() time.Time { return stamp }
	write := func(a Asset, at time.Time) {
		t.Helper()
		stamp = at
		a.DiscoveredAt, a.LastSeen = at, at
		require.NoError(t, repo.UpsertAssets(ctx, []Asset{a}))
	}
	base := time.Now().Add(-time.Hour).Truncate(time.Second)
	write(Asset{ID: p + "role", Name: name, Type: "iam_role", Provider: ProviderAWS}, base.Add(-48*time.Hour))
	write(Asset{ID: p + "renamed", Name: name, Type: "iam_role", Provider: ProviderAWS}, base)
	write(Asset{ID: p + "renamed", Name: p + "other", Type: "iam_role", Provider: ProviderAWS}, base.Add(time.Second))
	write(Asset{ID: p + "declared", Name: name, Type: "declared_cloud_identity"}, base.Add(2*time.Second))

	got, err := repo.FindByExactName(ctx, name, 25)
	require.NoError(t, err)
	ids := make([]string, 0, len(got))
	for _, a := range got {
		ids = append(ids, a.ID)
	}
	require.Equal(t, []string{p + "role"}, ids)
	require.Equal(t, name, got[0].Name, "hydrated from the by-id read")
}
