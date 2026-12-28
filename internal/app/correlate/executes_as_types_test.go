package correlate

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The blast floor reads the rows of graphschema.ExecRoleTypes whole for their
// declared identity, so the list is the rule's workloads: the types it reads
// less the principals it links to and the cluster whose issuer it checks.
func TestExecRoleTypesAreTheRuleWorkloads(t *testing.T) {
	notWorkloads := map[string]bool{
		"iam_role": true, "gcp_service_account": true, "azure_service_principal": true, "azure_managed_identity": true,
		"eks_cluster": true,
	}
	var workloads []string
	for _, typ := range (ExecutesAs{}).InterestedIn() {
		if !notWorkloads[typ] {
			workloads = append(workloads, typ)
		}
	}
	require.ElementsMatch(t, workloads, graphschema.ExecRoleTypes)
}
