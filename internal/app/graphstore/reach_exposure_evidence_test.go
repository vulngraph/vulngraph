package graphstore

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type unsweptEdges struct{ stubEdges }

func (s unsweptEdges) AllEdges(ctx context.Context, p asset.SyncProjection) (asset.EdgeSyncResult, error) {
	res, err := s.stubEdges.AllEdges(ctx, p)
	res.ExposureUnswept = true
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
	t.Run("unswept", func(t *testing.T) {
		svc := syncCatalogueFixture(t, assets, unsweptEdges{stubEdges{edges}}, nil)
		require.Equal(t, ReachUnknown, hops(t, svc, "i-public"), "no sweep stands behind the missing seed")
		require.Equal(t, ReachUnknown, hops(t, svc, "fn-claimed"))
		require.Equal(t, 0, hops(t, svc, "lb-1"), "a drawn seed is still positive evidence")
		require.False(t, svc.reachComplete.Load())
	})
}
