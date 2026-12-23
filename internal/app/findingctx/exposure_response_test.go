package findingctx

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// A failed exposed_to_internet read is served as edge_known false with no
// tier, so internet_facing false never reads as a measured "not exposed"; a
// supply-chain lineage carries its workloads' exposure the same way.
func TestToResponse_ExposureKnownness(t *testing.T) {
	for name, tc := range map[string]struct {
		exposure respond.ExposureFlags
		want     string
	}{
		"edge read failed":   {respond.ExposureFlags{EdgeTier: asset.PublicAccessNone}, `"edge_known":false`},
		"no exposure edge":   {respond.ExposureFlags{EdgeKnown: true, EdgeTier: asset.PublicAccessNone}, `"edge_known":true,"edge_tier":"none"`},
		"possible exposure":  {respond.ExposureFlags{EdgeKnown: true, EdgeTier: asset.PublicAccessPossible}, `"edge_known":true,"edge_tier":"possible"`},
		"confirmed exposure": {respond.ExposureFlags{EdgeKnown: true, EdgeTier: asset.PublicAccessConfirmed, InternetFacing: true}, `"edge_known":true,"edge_tier":"confirmed"`},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(ToResponse(FindingContext{ContextPack: respond.ContextPack{Exposure: tc.exposure}}).Exposure)
			require.NoError(t, err)
			require.Contains(t, string(data), tc.want)
			if !tc.exposure.EdgeKnown {
				require.NotContains(t, string(data), "edge_tier", "an unread tier is absent, never none")
			}
		})
	}

	lineage := func(sc respond.SupplyChainPath) *repositoryLineageResp {
		return ToResponse(FindingContext{ContextPack: respond.ContextPack{SupplyChain: &sc}}).RepositoryLineage
	}
	unread := lineage(respond.SupplyChainPath{ExposureTier: asset.PublicAccessNone})
	require.False(t, unread.ExposureKnown)
	require.Empty(t, unread.ExposureTier, "an unread lineage's exposure is unmeasured, never none")
	read := lineage(respond.SupplyChainPath{ExposureKnown: true, ExposureTier: asset.PublicAccessPossible, Running: 2})
	require.Equal(t, asset.PublicAccessPossible, read.ExposureTier)
	require.Equal(t, 2, read.WorkloadsRunning)
}
