package graphschema

import (
	"fmt"
	"slices"
)

// ExecRoleKey is the metadata key a workload declares the identity it runs as
// in: a role ARN for AWS, a "serviceAccount:<email>" for GCP. correlate's
// executes_as rule draws its edge only to a principal the inventory holds.
const ExecRoleKey = "exec_role"

// ExecRoleTypes are the asset types whose rows declare ExecRoleKey (the
// workloads correlate's ExecutesAs reads; TestExecRoleTypesAreTheRuleWorkloads
// pins the two together). A walk reader that holds types only reads these
// rows whole for the floor.
var ExecRoleTypes = []string{
	"lambda_function", "gce_instance", "ecs_service", "cloud_function", "ecs_task_definition",
	"cloudrun_service", "k8s_pod", "k8s_service_account", "azure_webapp", "azure_function", "azure_vm",
}

// DeclaresExecRole reports whether rows of the type can declare ExecRoleKey.
func DeclaresExecRole(assetType string) bool { return slices.Contains(ExecRoleTypes, assetType) }

// BlastExecRoleMissingReason is why a walk that holds workloads running as
// identities the inventory does not hold counts only a floor, or "" for none:
// with no executes_as edge the walk stops at the workload, and what the role
// grants is not counted. The roles are named in sorted order, so every walk
// states one reason for one set.
func BlastExecRoleMissingReason(roles []string) string {
	roles = slices.Clone(roles)
	slices.Sort(roles)
	roles = slices.Compact(roles)
	switch len(roles) {
	case 0:
		return ""
	case 1:
		return "runs as " + roles[0] + ", which is not in the inventory, so what that identity can reach is not counted"
	}
	return fmt.Sprintf("runs as %s and %d other identities that are not in the inventory, so what they can reach is not counted",
		roles[0], len(roles)-1)
}
