package conformance

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

func TestRetriedComparesRowIdentity(t *testing.T) {
	clean := collect.Result{Assets: []asset.Asset{{ID: "a", Type: "ec2_instance"}}}
	retried := collect.Result{Assets: []asset.Asset{{ID: "b", Type: "ec2_instance"}}}
	require.NotEmpty(t, Retried(clean, retried))
	require.Empty(t, Retried(clean, clean))
}

func TestUnitFailedChecksUnaffectedClaimCount(t *testing.T) {
	claim := collect.ScopeEnumeration{Scope: "region-b/ec2:instances", Types: []string{"ec2_instance"}, Count: 2}
	whole := collect.Result{CompletedEnumerations: []collect.ScopeEnumeration{claim}}
	claim.Count = 1
	joined := collect.Result{Partial: true, UnreadScopes: []string{"region-a"}, CompletedEnumerations: []collect.ScopeEnumeration{claim}}
	identity := func(s string) string { return s }
	require.NotEmpty(t, UnitFailed(whole, joined, Unit{"region-a"}, identity, nil))
	joined.CompletedEnumerations[0].Count = 2
	require.Empty(t, UnitFailed(whole, joined, Unit{"region-a"}, identity, nil))
}
