package enrich

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The dependents verdict a list row is served from is the finding context's:
// respond's TestAssessImpact_DependentsAgreeWithTheListRow holds the same
// rows, and each must read the same there.
func TestAssessSafety_DependentsVerdictIsTheContexts(t *testing.T) {
	now := time.Now()
	role := asset.Asset{ID: "arn:aws:iam::111111111111:role/r", Type: "iam_role", LastSeen: now}
	edges := func(n int) []asset.Edge {
		out := make([]asset.Edge, n)
		for i := range out {
			out[i] = asset.Edge{SrcID: fmt.Sprintf("src-%d", i), DstID: role.ID, EdgeType: dependentEdgeTypes[0]}
		}
		return out
	}
	cases := []struct {
		name string
		seed asset.Asset
		in   []asset.Edge
		want string
	}{
		{"modelled, none", role, nil, finding.DependentsReadExact},
		{"modelled, some", role, edges(3), finding.DependentsReadExact},
		{"not in the inventory", asset.Asset{}, nil, ""},
		{"not in the inventory, a cut read", asset.Asset{}, edges(graphschema.MaxDependentEdges + 1), ""},
		{"a read cut at its cap", role, edges(graphschema.MaxDependentEdges + 1), finding.DependentsReadFloor},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := fakeSafetyProvider{seed: tc.seed, into: map[string][]asset.Edge{dependentEdgeTypes[0]: tc.in}}
			f := finding.Finding{ResourceID: role.ID, ResourceType: role.Type}
			sig := assessSafety(context.Background(), p, nil, f, tc.seed, now)
			assert.Equal(t, tc.want, finding.DependentsReadOf(sig.DependentsKnown, sig.DependentsFloor))
		})
	}
	failed := assessSafety(context.Background(), fakeSafetyProvider{seed: role, edgesErr: fmt.Errorf("ch down")}, nil,
		finding.Finding{ResourceID: role.ID, ResourceType: role.Type}, role, now)
	assert.False(t, failed.DependentsKnown, "a failed read measures nothing")
}
