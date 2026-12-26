package respond

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// groupLineage serves a security group's membership edges and an exposure
// claim per member in one batch; the group itself no exposure rule grades.
// Per-id tier reads of members fail the test: the members are read in one
// batched claim read.
type groupLineage struct {
	t        *testing.T
	members  []string
	claims   map[string]string
	claimErr error
	batches  *int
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
	if id != "sg-1" {
		l.t.Errorf("member %s read one by one", id)
	}
	return asset.ExposureTierUnknown, asset.ExposureUnknownNotEvaluated, nil
}

func (l groupLineage) ExposureClaims(_ context.Context, ids []string) (map[string]string, error) {
	*l.batches++
	out := map[string]string{}
	for _, id := range ids {
		if c, ok := l.claims[id]; ok {
			out[id] = c
		}
	}
	return out, l.claimErr
}

func sgFinding() finding.Finding {
	return finding.Finding{ID: "f-sg", Source: "cspm", Type: "misconfiguration", CheckID: "aws-security-group-world-open-admin-port",
		ResourceID: "sg-1", ResourceType: "security_group"}
}

func groupPack(t *testing.T, l groupLineage) (ContextPack, int) {
	t.Helper()
	n := 0
	l.t, l.batches = t, &n
	pack, err := NewReadService(fakeBlast{n: 0}, nil, l).Context(t.Context(), sgFinding())
	require.NoError(t, err)
	return pack, n
}

// A security group's own exposure no rule grades; its confirmed-exposed member
// is what the pack can say, never "unknown" beside a scored internet path.
func TestContext_SecurityGroupCarriesItsMembersExposure(t *testing.T) {
	lin := groupLineage{members: []string{"i-public", "i-private"}, claims: map[string]string{"i-public": asset.PublicAccessConfirmed}}
	pack, batches := groupPack(t, lin)
	require.Equal(t, 1, batches, "one batched read for every member")
	require.False(t, pack.Exposure.EdgeKnown, "the group's own tier stays unknown")
	require.Equal(t, asset.PublicAccessConfirmed, pack.Exposure.MemberTier)
	require.Equal(t, []string{"i-public"}, pack.Exposure.MemberExposed)
	require.True(t, pack.Exposure.MemberComplete)

	lin.claims["i-public"] = asset.PublicAccessPossible
	pack, _ = groupPack(t, lin)
	require.Equal(t, asset.PublicAccessPossible, pack.Exposure.MemberTier)

	lin.claims = map[string]string{}
	pack, _ = groupPack(t, lin)
	require.Empty(t, pack.Exposure.MemberTier, "no exposed member says nothing: membership edges miss members")

	lin.claimErr = errors.New("ch down")
	pack, _ = groupPack(t, lin)
	require.Empty(t, pack.Exposure.MemberTier)
	require.False(t, pack.Exposure.MemberComplete, "a failed read is no complete read")
}

// A group with more members than the read covers says so: its possible tier
// is about the members read, not every member.
func TestContext_SecurityGroupMembersPastTheCapAreIncomplete(t *testing.T) {
	var members []string
	for i := range maxGroupMembersRead + 1 {
		members = append(members, "i-"+strconv.Itoa(1000+i))
	}
	pack, batches := groupPack(t, groupLineage{members: members, claims: map[string]string{members[0]: asset.PublicAccessPossible}})
	require.Equal(t, 1, batches)
	require.Equal(t, asset.PublicAccessPossible, pack.Exposure.MemberTier)
	require.False(t, pack.Exposure.MemberComplete)
}
