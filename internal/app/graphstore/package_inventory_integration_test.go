//go:build integration

package graphstore

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/db"
)

func TestPackageInventory_ResidentCoreAndOnDemandQueries(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("TEST_CLICKHOUSE_URL must point to an isolated migrated test database")
	}
	ctx := context.Background()
	ch, err := db.NewCH(ctx, dsn, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	inv := asset.NewService(asset.NewCHRepo(ch))
	assets, edges := packageUsageFixture()
	// Real storage timestamps keep liveness/freshness gates in this test.
	for i := range assets {
		assets[i].LastSeen = time.Now()
	}
	assets[1].RiskScore = 10
	assets[2].RiskScore = 80
	edges = append(edges, asset.Edge{SrcID: "pod-1", SrcType: "k8s_pod", DstID: InternetNodeID, DstType: "internet", EdgeType: "exposed_to_internet", Properties: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}})
	t.Cleanup(func() {
		for _, a := range assets {
			_ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE id=? SETTINGS mutations_sync=1", a.ID)
			_ = ch.Exec(ctx, "ALTER TABLE graph_edges DELETE WHERE src_id=? SETTINGS mutations_sync=1", a.ID)
		}
	})
	require.NoError(t, inv.Ingest(ctx, assets, edges))
	risk, err := inv.PackageRiskByRunner(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 80, risk["image/sha256:abc"])
	require.EqualValues(t, 80, risk["example-corp/api-service"])
	versions, err := inv.FindPackageVersions(ctx, "@example-corp/db-client", 101)
	require.NoError(t, err)
	require.Len(t, versions, 1)

	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	svc.WithPackageInventory(explore.NewCHRepo(ch), inv)
	const pkg = "pkg:npm/@example-corp/db-client@1.2.0"
	require.NoError(t, svc.SyncFromSources(ctx, 0, inv, inv, stubSignals{map[string]NodeSignals{pkg: {HasKEV: true, MaxScore: 90}}}))
	core, err := svc.MatchSeed(ctx, explore.NodeMatch{IDs: []string{pkg}}, 10)
	require.NoError(t, err)
	require.Empty(t, core)
	require.NotContains(t, svc.lastNodeIDs, pkg)
	image, err := svc.MatchSeed(ctx, explore.NodeMatch{IDs: []string{"image/sha256:abc"}}, 10)
	require.NoError(t, err)
	require.Len(t, image, 1)
	require.GreaterOrEqual(t, image[0].Score, 80, "package risk must survive projection")
	for _, q := range NamedQueries {
		if !q.Inventory {
			continue
		}
		t.Run(q.Name, func(t *testing.T) {
			result, err := svc.RunNamedQuery(ctx, q.Name, map[string]string{"name": "@example-corp/db-client"})
			require.NoError(t, err)
			require.Contains(t, nodeIDs(result.Nodes), pkg)
			require.NotEmpty(t, result.Edges)
			if q.Name == "package_running_workloads" {
				require.Contains(t, nodeIDs(result.Nodes), "pod-1")
			}
		})
	}
	merged := explore.NewFallbackRepo(svc, explore.NewCHRepo(ch))
	combined, nodes, cut, err := merged.Neighbors(ctx, []string{"image/sha256:abc"}, nil, explore.DirectionBoth)
	require.NoError(t, err)
	require.False(t, cut)
	require.Contains(t, nodeIDs(nodes), pkg)
	require.Contains(t, nodeIDs(nodes), "pod-1")
	require.True(t, slices.ContainsFunc(combined, func(e explore.Edge) bool { return e.EdgeType == "runs_package" }))
	require.True(t, slices.ContainsFunc(combined, func(e explore.Edge) bool { return e.EdgeType == "RunsImage" }))
}

// A package is recorded on its image, and exposure on the pod running it. The
// exposed-host queries must follow that one hop for confirmed exposure only.
func TestPackageInventory_ExposedHostIsTheImageOfAConfirmedWorkload(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("TEST_CLICKHOUSE_URL must point to an isolated migrated test database")
	}
	ctx := context.Background()
	ch, err := db.NewCH(ctx, dsn, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	inv := asset.NewService(asset.NewCHRepo(ch))

	var assets []asset.Asset
	var edges []asset.Edge
	signals := map[string]NodeSignals{}
	pkgOf := func(kind string) string { return "pkg:npm/exposed-host-" + kind + "@1.0.0" }
	for _, kind := range []string{"confirmed", "possible", "private"} {
		pod, image, pkg := "exposed-host/pod/"+kind, "exposed-host/image/"+kind, pkgOf(kind)
		assets = append(assets,
			asset.Asset{ID: pod, Name: pod, Type: "k8s_pod", Provider: "kubernetes", LastSeen: time.Now()},
			asset.Asset{ID: image, Name: image, Type: "container_image", Provider: "kubernetes", LastSeen: time.Now()},
			asset.Asset{ID: pkg, Name: "exposed-host-" + kind, Type: "package", RiskScore: 80, LastSeen: time.Now(),
				Metadata: map[string]string{"ecosystem": "npm", "version": "1.0.0"}})
		edges = append(edges,
			asset.Edge{SrcID: pod, SrcType: "k8s_pod", DstID: image, DstType: "container_image", EdgeType: "runs_image"},
			asset.Edge{SrcID: image, SrcType: "container_image", DstID: pkg, DstType: "package", EdgeType: "runs_package"})
		signals[pkg] = NodeSignals{HasKEV: true, MaxScore: 90}
	}
	exposure := func(kind string, properties map[string]string) asset.Edge {
		return asset.Edge{SrcID: "exposed-host/pod/" + kind, SrcType: "k8s_pod", DstID: InternetNodeID, DstType: "internet",
			EdgeType: "exposed_to_internet", Properties: properties}
	}
	edges = append(edges,
		exposure("confirmed", map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}),
		exposure("possible", map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}))
	t.Cleanup(func() {
		for _, a := range assets {
			_ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE id=? SETTINGS mutations_sync=1", a.ID)
			_ = ch.Exec(ctx, "ALTER TABLE graph_edges DELETE WHERE src_id=? SETTINGS mutations_sync=1", a.ID)
		}
	})
	require.NoError(t, inv.Ingest(ctx, assets, edges))

	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	svc.WithPackageInventory(explore.NewCHRepo(ch), inv)
	require.NoError(t, svc.SyncFromSources(ctx, 0, inv, inv, stubSignals{signals}))

	for _, name := range []string{"supply_chain_exposure", "kev_packages_on_exposed_assets"} {
		t.Run(name, func(t *testing.T) {
			result, err := svc.RunNamedQuery(ctx, name, nil)
			require.NoError(t, err)
			ids := nodeIDs(result.Nodes)
			require.Contains(t, ids, pkgOf("confirmed"))
			require.NotContains(t, ids, pkgOf("possible"), "possible public access is not a confirmed entry point")
			require.NotContains(t, ids, pkgOf("private"))
		})
	}
}
