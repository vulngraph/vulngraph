package graphstore

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

type unsweptEdges struct{ stubEdges }

func (s unsweptEdges) AllEdges(ctx context.Context, p asset.SyncProjection) (asset.EdgeSyncResult, error) {
	res, err := s.stubEdges.AllEdges(ctx, p)
	res.ExposureUnswept = true
	return res, err
}

type viewlessEdges struct{ stubEdges }

func (s viewlessEdges) AllEdges(ctx context.Context, p asset.SyncProjection) (asset.EdgeSyncResult, error) {
	res, err := s.stubEdges.AllEdges(ctx, p)
	res.ExposureView = time.Time{}
	return res, err
}

// A public-IP instance the walk never reaches is "contained" only if the absence
// of an exposure seed is a measurement. Without a recent exposure sweep the
// seeds are not one (asset.Service.ExposureTier reads unknown for every such
// asset), and an asset whose own metadata claims exposure no edge draws is not
// one either: both must serve ReachUnknown, never ReachNone, from the cache
// enrich reads.
func TestSync_ReachNoneNeedsExposureEvidence(t *testing.T) {
	ec2 := asset.Asset{ID: "i-public", Name: "web", Type: "ec2_instance", Provider: "aws", RiskScore: 40, PublicIP: "203.0.113.7",
		Metadata: map[string]string{"in_public_subnet": "true"}}
	claimed := asset.Asset{ID: "fn-claimed", Name: "fn", Type: "lambda_function", Provider: "aws", RiskScore: 40,
		Metadata: map[string]string{"public": "true"}}
	lb := asset.Asset{ID: "lb-1", Name: "lb", Type: "load_balancer", Provider: "aws", RiskScore: 40}
	assets := []asset.Asset{ec2, claimed, lb}
	edges := []asset.Edge{exposedEdge("lb-1", "load_balancer", nil)}

	hops := func(t *testing.T, svc *Service, id string) int {
		t.Helper()
		sig, err := svc.TryNodeSignals(t.Context(), id)
		require.NoError(t, err)
		return sig.InternetHops
	}

	t.Run("swept", func(t *testing.T) {
		svc := syncCatalogueFixture(t, assets, stubEdges{edges}, nil)
		require.Equal(t, ReachNone, hops(t, svc, "i-public"), "a fresh sweep drew no exposure for it: measured unreachable")
		require.Equal(t, ReachUnknown, hops(t, svc, "fn-claimed"), "its metadata claims exposure no edge draws")
		require.Equal(t, 0, hops(t, svc, "lb-1"))
	})
	t.Run("first seen after the sweep's view", func(t *testing.T) {
		fresh := ec2
		fresh.ID, fresh.FirstDiscoveredAt = "i-new", fixtureSweepView.Add(-time.Minute)
		svc := syncCatalogueFixture(t, append([]asset.Asset{fresh}, assets...), stubEdges{edges}, nil)
		require.Equal(t, ReachUnknown, hops(t, svc, "i-new"), "no sweep has drawn its edges yet")
		require.Equal(t, ReachNone, hops(t, svc, "i-public"), "an asset the sweep evaluated keeps its answer")
		require.True(t, svc.reachComplete.Load(), "the edge set itself is complete")
	})
	t.Run("no sweep view", func(t *testing.T) {
		svc := syncCatalogueFixture(t, assets, viewlessEdges{stubEdges{edges}}, nil)
		require.Equal(t, ReachUnknown, hops(t, svc, "i-public"), "a zero view holds no asset")
		require.Equal(t, 0, hops(t, svc, "lb-1"), "a drawn seed is still positive evidence")
	})
	t.Run("unswept", func(t *testing.T) {
		svc := syncCatalogueFixture(t, assets, unsweptEdges{stubEdges{edges}}, nil)
		require.Equal(t, ReachUnknown, hops(t, svc, "i-public"), "no sweep stands behind the missing seed")
		require.Equal(t, ReachUnknown, hops(t, svc, "fn-claimed"))
		require.Equal(t, 0, hops(t, svc, "lb-1"), "a drawn seed is still positive evidence")
		require.False(t, svc.reachComplete.Load())
	})
}

// staleSweepEdges is a complete edge fetch whose exposure sweep completed at
// sweptAt.
type staleSweepEdges struct {
	stubEdges
	sweptAt time.Time
}

func (s staleSweepEdges) AllEdges(ctx context.Context, p asset.SyncProjection) (asset.EdgeSyncResult, error) {
	res, err := s.stubEdges.AllEdges(ctx, p)
	res.ExposureSweptAt = s.sweptAt
	return res, err
}

// A complete edge fetch is no proof that correlation still runs: the graph is
// rebuilt only when a sync runs, so a build made behind a fresh sweep keeps
// serving its "not reached" after correlation stops. Once the sweep behind
// the served graph leaves the freshness window, a node the build measured as
// not reached is unknown at every NodeSignals answer (cache hit and graph
// read), and a drawn path is still served.
func TestServedReach_NotReachedExpiresWithTheSweepBehindIt(t *testing.T) {
	ec2 := asset.Asset{ID: "i-private", Name: "web", Type: "ec2_instance", Provider: "aws", RiskScore: 40}
	lb := asset.Asset{ID: "lb-1", Name: "lb", Type: "load_balancer", Provider: "aws", RiskScore: 40}
	edges := []asset.Edge{exposedEdge("lb-1", "load_balancer", nil)}
	hops := func(t *testing.T, svc *Service, id string) int {
		t.Helper()
		sig, err := svc.TryNodeSignals(t.Context(), id)
		require.NoError(t, err)
		return sig.InternetHops
	}

	svc := syncCatalogueFixture(t, []asset.Asset{ec2, lb}, stubEdges{edges}, nil)
	require.Equal(t, ReachNone, hops(t, svc, "i-private"), "a fresh sweep stands behind the build")
	reach, _ := svc.EdgeSyncHealth()
	require.True(t, reach)

	svc.reachUntil.Store(time.Now().Add(-time.Minute).UnixNano())
	require.Equal(t, ReachUnknown, hops(t, svc, "i-private"), "the sweep behind the build has gone stale")
	svc.nodeSignalsCache.Delete("i-private")
	require.Equal(t, ReachUnknown, hops(t, svc, "i-private"), "the graph read is served through the same check")
	require.Equal(t, 0, hops(t, svc, "lb-1"), "a drawn seed is still positive evidence")
	reach, _ = svc.EdgeSyncHealth()
	require.False(t, reach, "the reach gauge reads incomplete")

	stale := syncCatalogueFixture(t, []asset.Asset{ec2, lb},
		staleSweepEdges{stubEdges{edges}, time.Now().Add(-graphschema.EdgeFreshnessWindow - time.Hour)}, nil)
	require.Equal(t, ReachUnknown, hops(t, stale, "i-private"), "a build whose sweep was already stale vouches for nothing")
}
