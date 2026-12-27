package asset

import (
	"context"
	"fmt"
	"slices"
)

// MetaExecRole is the metadata key a workload declares the identity it runs
// as in: a role ARN, a "serviceAccount:<email>" (correlate ExecutesAs).
const MetaExecRole = "exec_role"

// missingExecRoleFloor is why an outward walk holding assets counts only a
// floor because one of them runs as an identity the inventory does not hold,
// or "". correlate draws executes_as only to an inventoried principal, so a
// Lambda whose execution role was not collected walks to nothing: its 0 reads
// as "touches nothing" while whatever the role grants is unknown. A declared
// identity the walk does not hold is read, so one held in the inventory (the
// walk stopped short of it, or an annotation its trust policy refuses) is no
// floor.
func (s *Service) missingExecRoleFloor(ctx context.Context, assets []Asset) (string, error) {
	held := make(map[string]bool, len(assets))
	for _, a := range assets {
		held[a.ID] = true
	}
	var declared []string
	for _, a := range assets {
		if role := a.Metadata[MetaExecRole]; role != "" && role != a.ID && !held[role] && !slices.Contains(declared, role) {
			declared = append(declared, role)
		}
	}
	if len(declared) == 0 {
		return "", nil
	}
	rows, err := s.repo.ByIDs(ctx, declared)
	if err != nil {
		return "", fmt.Errorf("missingExecRoleFloor: %d identities: %w", len(declared), err)
	}
	for _, r := range rows {
		declared = slices.DeleteFunc(declared, func(id string) bool { return id == r.ID })
	}
	return ExecRoleMissingReason(declared), nil
}

// ExecRoleMissingReason is the floor reason for workloads that run as
// identities the inventory does not hold, or "" for none.
func ExecRoleMissingReason(roles []string) string {
	switch len(roles) {
	case 0:
		return ""
	case 1:
		return "runs as " + roles[0] + ", which is not in the inventory, so what that identity can reach is not counted"
	}
	return fmt.Sprintf("runs as %s and %d other identities that are not in the inventory, so what they can reach is not counted",
		roles[0], len(roles)-1)
}
