package respond

import (
	"context"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// maxGroupMembersRead bounds the members whose exposure claims a security
// group's pack reads, in one batched edge read.
const maxGroupMembersRead = 500

// maxGroupMembersShown bounds the exposed members a pack names.
const maxGroupMembersShown = 5

// groupMembersApply reports that f is on a security group whose own exposure
// no rule grades (asset.ExposureUnknownNotEvaluated): what its rules expose is
// its members, so their tiers are what can be said.
func groupMembersApply(f finding.Finding, in packInputs) bool {
	return f.ResourceType == "security_group" && f.ResourceID != "" &&
		!in.edgeKnown && in.edgeUnknown == asset.ExposureUnknownNotEvaluated && in.depsKnown
}

// groupMembers is what memberExposure found: the strongest claim among the
// members read (confirmed or possible, "" for none), the members at it, and
// whether every member the membership edges name was read.
type groupMembers struct {
	tier     string
	exposed  []string
	complete bool
}

// memberExposure reads the exposure claims of the group's members (the
// sources of its inbound membership edges, the first maxGroupMembersRead of
// them) in one batched read. No claim among them is never "not exposed":
// membership edges do not model every member (graphschema.DependentsModelled),
// and a claim is not a sweep's verdict. A failed read finds nothing.
func (s *Service) memberExposure(ctx context.Context, groupID string, deps []asset.Edge) groupMembers {
	if s.lineage == nil {
		return groupMembers{}
	}
	var members []string
	for _, e := range deps {
		if e.DstID == groupID && e.SrcID != "" && e.SrcID != groupID && !slices.Contains(members, e.SrcID) {
			members = append(members, e.SrcID)
		}
	}
	slices.Sort(members)
	read := members[:min(len(members), maxGroupMembersRead)]
	claims, err := s.lineage.ExposureClaims(ctx, read)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("group_id", groupID).Msg("respond: security group members' exposure unread")
		return groupMembers{}
	}
	out := groupMembers{complete: len(read) == len(members)}
	for _, tier := range []string{asset.PublicAccessConfirmed, asset.PublicAccessPossible} {
		for _, id := range read {
			if claims[id] == tier {
				out.exposed = append(out.exposed, id)
			}
		}
		if len(out.exposed) > 0 {
			out.tier, out.exposed = tier, out.exposed[:min(len(out.exposed), maxGroupMembersShown)]
			return out
		}
	}
	return out
}
