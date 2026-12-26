package findingctx

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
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

	// A security group has no exposure rule of its own; where's exposure line
	// rests on its members. The block said edge_known false, which the tool
	// doc called a failed read, beside where's "yes ... (confirmed)".
	for name, tc := range map[string]struct {
		exposure respond.ExposureFlags
		want     string
	}{
		"group with a confirmed member": {
			respond.ExposureFlags{EdgeUnknown: asset.ExposureUnknownNotEvaluated, MemberTier: asset.PublicAccessConfirmed, MemberExposed: []string{"i-1"}},
			`"edge_known":false,"edge_unknown_reason":"no exposure rule covers this kind of resource (security group)","member_tier":"confirmed"`,
		},
		"failed read": {
			respond.ExposureFlags{EdgeUnknown: asset.ExposureUnknownReadFailed},
			`"edge_known":false,"edge_unknown_reason":"the exposure read failed"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			fc := FindingContext{ContextPack: respond.ContextPack{
				Finding: finding.Finding{ResourceID: "sg-0example", ResourceType: "security_group"}, Exposure: tc.exposure,
			}}
			data, err := json.Marshal(ToResponse(fc).Exposure)
			require.NoError(t, err)
			require.Contains(t, string(data), tc.want)
		})
	}
	for name, pack := range map[string]respond.ContextPack{
		"a measured exposure":       {Finding: finding.Finding{ResourceID: "i-0example"}, Exposure: respond.ExposureFlags{EdgeKnown: true}},
		"no resource to read":       {Exposure: respond.ExposureFlags{EdgeUnknown: asset.ExposureUnknownReadFailed}},
		"no exposure read recorded": {Finding: finding.Finding{ResourceID: "pkg:npm/x@1"}},
	} {
		data, err := json.Marshal(ToResponse(FindingContext{ContextPack: pack}).Exposure)
		require.NoError(t, err)
		require.NotContains(t, string(data), "edge_unknown_reason", name)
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
