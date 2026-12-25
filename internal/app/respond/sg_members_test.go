package respond

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// groupLineage serves a security group's membership edges and a tier per
// resource; the group itself no exposure rule grades.
type groupLineage struct {
	members []string
	tiers   map[string]string
}

func (l groupLineage) EdgesInto(context.Context, string, string) ([]asset.Edge, error) {
	return nil, nil
}

func (l groupLineage) EdgesIntoTypes(_ context.Context, dst string, _ []string) ([]asset.Edge, error) {
	out := make([]asset.Edge, 0, len(l.members))
	for _, m := range l.members {
		out = append(out, asset.Edge{SrcID: m, SrcType: "ec2_instance", DstID: dst, DstType: "security_group", EdgeType: "protected_by"})
	}
	return out, nil
}

func (l groupLineage) ExposureAssessByID(_ context.Context, id string) (string, asset.ExposureUnknown, error) {
	if t, ok := l.tiers[id]; ok {
		return t, "", nil
	}
	return asset.ExposureTierUnknown, asset.ExposureUnknownNotEvaluated, nil
}

func sgFinding() finding.Finding {
	return finding.Finding{ID: "f-sg", Source: "cspm", Type: "misconfiguration", CheckID: "aws-security-group-world-open-admin-port",
		ResourceID: "sg-1", ResourceType: "security_group"}
}

// A security group's own exposure no rule grades; its confirmed-exposed member
// is what the pack can say, never "unknown" beside a scored internet path.
func TestContext_SecurityGroupCarriesItsMembersExposure(t *testing.T) {
	lin := groupLineage{members: []string{"i-public", "i-private"}, tiers: map[string]string{
		"i-public": asset.PublicAccessConfirmed, "i-private": asset.PublicAccessNone,
	}}
	pack, err := NewReadService(fakeBlast{n: 0}, nil, lin).Context(t.Context(), sgFinding())
	require.NoError(t, err)
	require.False(t, pack.Exposure.EdgeKnown, "the group's own tier stays unknown")
	require.Equal(t, asset.PublicAccessConfirmed, pack.Exposure.MemberTier)
	require.Equal(t, []string{"i-public"}, pack.Exposure.MemberExposed)

	lin.tiers["i-public"] = asset.PublicAccessPossible
	pack, err = NewReadService(fakeBlast{n: 0}, nil, lin).Context(t.Context(), sgFinding())
	require.NoError(t, err)
	require.Equal(t, asset.PublicAccessPossible, pack.Exposure.MemberTier)

	lin.tiers = map[string]string{"i-public": asset.PublicAccessNone}
	pack, err = NewReadService(fakeBlast{n: 0}, nil, lin).Context(t.Context(), sgFinding())
	require.NoError(t, err)
	require.Empty(t, pack.Exposure.MemberTier, "no exposed member says nothing: membership edges miss members")
}
