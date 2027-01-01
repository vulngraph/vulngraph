package jobs

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
)

func TestEKSReconciliationInputRequiresCompletedCoverage(t *testing.T) {
	parent := connector.Connector{Config: map[string]string{}}
	result := collect.Result{
		ReadScopes:            []string{"eu-west-1", "global services"},
		Assets:                []asset.Asset{{ID: "arn:aws:eks:eu-west-1:111111111111:cluster/one", Name: "one", Region: "eu-west-1", AccountID: "111111111111", Type: "eks_cluster"}, {Type: "ec2_instance"}},
		CompletedEnumerations: []collect.ScopeEnumeration{{Scope: "eu-west-1/eks:clusters", Account: "111111111111", Types: []string{"eks_cluster"}, Count: 1}},
	}
	clusters, regions, complete := eksReconciliationInput(parent, result, false)
	require.True(t, complete)
	require.Equal(t, map[string]string{"eu-west-1": "111111111111"}, regions)
	require.Equal(t, []connector.DiscoveredEKSCluster{{ARN: result.Assets[0].ID, Name: "one", Region: "eu-west-1"}}, clusters)
	_, _, complete = eksReconciliationInput(parent, result, true)
	require.False(t, complete)
	result.UnreadScopes = []string{"eu-west-2"}
	_, _, complete = eksReconciliationInput(parent, result, false)
	require.False(t, complete)
	result.UnreadScopes = nil
	result.ReadScopes = append(result.ReadScopes, "eu-west-2")
	_, _, complete = eksReconciliationInput(parent, result, false)
	require.False(t, complete)
	result.ReadScopes = result.ReadScopes[:2]
	readScopes := result.ReadScopes
	result.ReadScopes = nil
	_, _, complete = eksReconciliationInput(parent, result, false)
	require.False(t, complete)
	result.ReadScopes = readScopes
	parent.Config["excluded_regions"] = "eu-west-2"
	_, _, complete = eksReconciliationInput(parent, result, false)
	require.False(t, complete)
	delete(parent.Config, "excluded_regions")
	result.CompletedEnumerations[0].Count = 2
	_, _, complete = eksReconciliationInput(parent, result, false)
	require.False(t, complete)
	result.CompletedEnumerations[0].Account = ""
	_, _, complete = eksReconciliationInput(parent, result, false)
	require.False(t, complete)
}
