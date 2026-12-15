//go:build integration

package asset

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// TestCHRepo_AccountIaCAttribution pins what the rollup counts: live resources
// of an account, each once under its strongest IaC defined_in edge of at least
// medium confidence; never an edge another rule drew, never a resource of another
// account or an IaC declaration row.
//
// Requires `docker compose up` and applied migrations (graph migrate).
func TestCHRepo_AccountIaCAttribution(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)
	svc := NewService(repo)

	p := "it-iac-" + time.Now().Format("150405.000000") + "-"
	account, other := p+"acct", p+"other"
	now := time.Now().Truncate(time.Second)
	res := func(id, acct string) Asset {
		return Asset{ID: id, Name: id, Type: "s3_bucket", Provider: ProviderAWS, AccountID: acct, DiscoveredAt: now, LastSeen: now}
	}
	edge := func(src, repoID, rule, confidence, path string) Edge {
		return Edge{SrcID: src, SrcType: "s3_bucket", DstID: repoID, DstType: "github_repo", EdgeType: EdgeTypeDefinedIn,
			Properties: map[string]string{"rule": rule, "confidence": confidence, "path": path}}
	}
	infra, apps := p+"acme/infra", p+"acme/apps"
	assets := []Asset{
		res(p+"a", account), res(p+"b", account), res(p+"c", account), res(p+"d", account), res(p+"e", other),
		{ID: p + "decl", Name: "decl", Type: "declared_tf_resource", Provider: ProviderAWS, AccountID: account, DiscoveredAt: now, LastSeen: now},
	}
	edges := []Edge{
		edge(p+"a", infra, "tf_ownership", "high", ""),
		edge(p+"b", infra, "tf_ownership", "high", ""),
		// c has a weak claim by apps and a strong one by infra: the strongest counts.
		edge(p+"c", apps, "k8s_manifest_ownership", "low", "k8s/c.yaml"),
		edge(p+"c", infra, "tf_ownership", "high", ""),
		// d is attributed only by an image rule: not IaC attribution.
		edge(p+"d", apps, "image_ownership", "high", ""),
		edge(p+"e", infra, "tf_ownership", "high", ""),
		edge(p+"decl", infra, "tf_ownership", "high", ""),
	}
	require.NoError(t, svc.Ingest(ctx, assets, edges))

	stats, err := svc.RefreshAccountIaCRollup(ctx)
	require.NoError(t, err)
	require.Positive(t, stats.Rows)

	all, err := svc.AccountAttributions(ctx, []string{account, other})
	require.NoError(t, err)
	got := all[account]
	require.False(t, got.Truncated)
	require.Len(t, got.Groups, 1, "c's weak low-confidence claim by apps, d's image-rule edge, the other account and the declaration row are all out")
	require.Equal(t, infra, got.Groups[0].Repo)
	require.Equal(t, 3, got.Groups[0].Resources)
	require.ElementsMatch(t, []string{p + "a", p + "b", p + "c"}, got.Groups[0].Samples)
	require.WithinDuration(t, now, got.NewestSeen, 2*time.Second)
	require.Equal(t, 1, all[other].Groups[0].Resources)

	accounts, err := repo.AttributedAccounts(ctx, p, 3, 1000)
	require.NoError(t, err)
	var mine []string
	for _, a := range accounts {
		if strings.HasPrefix(a, p) {
			mine = append(mine, a)
		}
	}
	require.Equal(t, []string{account}, mine, "the other account has one attributed resource, under the minimum")

	// A second run replaces the rows by key; the account stays readable.
	_, err = svc.RefreshAccountIaCRollup(ctx)
	require.NoError(t, err)
	again, err := svc.AccountAttribution(ctx, account)
	require.NoError(t, err)
	require.Equal(t, 3, again.Groups[0].Resources)
}
