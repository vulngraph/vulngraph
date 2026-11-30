//go:build integration

package jobs

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/db"
)

// Identical private workloads with independently aged last exposure observations.
// Keep both nodes in the native projection with a separate current relationship.
func TestDerivedExposurePublicationAtFreshnessBoundary(t *testing.T) {
	if os.Getenv("PERF_ENVELOPE_ISOLATED") != "1" {
		t.Skip("requires isolated migrated stores")
	}
	ctx := t.Context()
	ch, err := db.NewCH(ctx, os.Getenv("PERF_APP_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	defer ch.Close()
	svc := asset.NewService(asset.NewCHRepo(ch))
	graph, err := graphstore.Open("", 256, 2, 1, "")
	require.NoError(t, err)
	defer graph.Close()
	now := time.Now().UTC()
	var assets []asset.Asset
	var edges []asset.Edge
	for _, id := range []string{"expiry-recent", "expiry-old"} {
		assets = append(assets, asset.Asset{ID: id, Name: id, Type: "cloudrun_service", Provider: asset.ProviderGCP, LastSeen: now, DiscoveredAt: now, Metadata: map[string]string{"public": "false"}})
		edges = append(edges, asset.Edge{SrcID: id, SrcType: "cloudrun_service", DstID: "expiry-role", DstType: "iam_role", EdgeType: "executes_as"})
	}
	assets = append(assets, asset.Asset{ID: "expiry-role", Name: "role", Type: "iam_role", Provider: asset.ProviderAWS, LastSeen: now, DiscoveredAt: now})
	require.NoError(t, svc.Ingest(ctx, assets, edges))
	require.NoError(t, ch.Exec(ctx, `INSERT INTO graph_edges(src_id,src_type,dst_id,dst_type,edge_type,properties,synced_at)
	VALUES ('expiry-recent','cloudrun_service','internet','internet','exposed_to_internet','{}',now()-INTERVAL 47 HOUR),
	('expiry-old','cloudrun_service','internet','internet','exposed_to_internet','{}',now()-INTERVAL 49 HOUR)`))
	rules := correlate.NewService(correlate.NewCHRepo(ch), svc, []correlate.Rule{correlate.InternetReachability{}}).WithStagedViews(correlate.DefaultStagedViewLimits())
	_, err = rules.Correlate(ctx)
	require.NoError(t, err)
	require.NoError(t, graph.SyncFromSources(ctx, 0, svc, svc, nil))
	require.Equal(t, int64(2), envelopeNativeCount(t, ctx, graph, "MATCH (a:Asset) WHERE a.id STARTS WITH 'expiry-' RETURN count(a) AS n"))
	for _, test := range []struct {
		id      string
		exposed bool
	}{{"expiry-recent", true}, {"expiry-old", false}} {
		observed, err := svc.IsExposedEdge(ctx, test.id)
		require.NoError(t, err)
		require.Equal(t, test.exposed, observed)
		published, err := graph.IsExposedEdge(ctx, test.id)
		require.NoError(t, err)
		require.Equal(t, test.exposed, published)
	}
}
