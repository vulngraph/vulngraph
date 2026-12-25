package respond

import (
	"context"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// maxGroupMembersRead bounds the members whose exposure a security group's
// pack reads, one tier read each.
const maxGroupMembersRead = 20

// maxGroupMembersShown bounds the exposed members a pack names.
const maxGroupMembersShown = 5

// groupMembersApply reports that f is on a security group whose own exposure
// no rule grades (asset.ExposureUnknownNotEvaluated): what its rules expose is
// its members, so their tiers are what can be said.
func groupMembersApply(f finding.Finding, in packInputs) bool {
	return f.ResourceType == "security_group" && f.ResourceID != "" &&
		!in.edgeKnown && in.edgeUnknown == asset.ExposureUnknownNotEvaluated && in.depsKnown
}

// memberExposure reads the exposure tier of the group's members (the sources
// of its inbound membership edges, the first maxGroupMembersRead of them) and
// returns the strongest tier, confirmed or possible, with the members at it.
// "" is no member read at either tier: membership edges do not model every
// member (graphschema.DependentsModelled), so it is never "not exposed". A
// failed member read is skipped the same way.
func (s *Service) memberExposure(ctx context.Context, groupID string, deps []asset.Edge) (string, []string) {
	if s.lineage == nil {
		return "", nil
	}
	var members []string
	for _, e := range deps {
		if e.DstID == groupID && e.SrcID != "" && e.SrcID != groupID && !slices.Contains(members, e.SrcID) {
			members = append(members, e.SrcID)
		}
	}
	slices.Sort(members)
	tier, ids := "", []string(nil)
	for _, id := range members[:min(len(members), maxGroupMembersRead)] {
		t, why, err := s.lineage.ExposureAssessByID(ctx, id)
		if err != nil || why != "" {
			if err != nil {
				log.FromContext(ctx).Warn().Err(err).Str("member_id", id).Msg("respond: security group member exposure unread")
			}
			continue
		}
		switch {
		case t == asset.PublicAccessConfirmed && tier != asset.PublicAccessConfirmed:
			tier, ids = t, []string{id}
		case t == tier && (t == asset.PublicAccessConfirmed || t == asset.PublicAccessPossible):
			ids = append(ids, id)
		case t == asset.PublicAccessPossible && tier == "":
			tier, ids = t, []string{id}
		}
	}
	return tier, ids[:min(len(ids), maxGroupMembersShown)]
}
