package asset

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

func edgesFrom(n int) []Edge {
	out := make([]Edge, n)
	for i := range out {
		out[i] = Edge{SrcID: fmt.Sprintf("src-%d", i), EdgeType: "can_assume"}
	}
	return out
}

// One rule decides what a dependents read measured, for the finding context's
// impact and the enrichment a list row serves alike.
func TestMeasureDependents(t *testing.T) {
	role := Asset{ID: "arn:aws:iam::111111111111:role/r", Type: "iam_role"}
	sg := Asset{ID: "sg-1", Type: "security_group"}
	unread := Asset{ID: "arn:aws:iam::111111111111:role/u", Type: "iam_role", Metadata: map[string]string{MetaAccessorsKnown: "false"}}
	cut := edgesFrom(graphschema.MaxDependentEdges + 1)
	cases := []struct {
		name         string
		seed         Asset
		edges        []Edge
		read         bool
		count        int
		known, floor bool
	}{
		{"modelled, none", role, nil, true, 0, true, false},
		{"modelled, some", role, edgesFrom(3), true, 3, true, false},
		{"the read failed", role, nil, false, 0, false, false},
		{"not in the inventory", Asset{}, nil, true, 0, false, false},
		{"the collector could not read who relies on it", unread, edgesFrom(2), true, 2, false, false},
		{"partly modelled, none found", sg, nil, true, 0, false, false},
		{"partly modelled, some found", sg, edgesFrom(2), true, 2, true, true},
		{"a read cut at its cap is a floor", role, cut, true, len(cut), true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := MeasureDependents(tc.seed, tc.edges, tc.read)
			assert.Equal(t, DependentsMeasure{Count: tc.count, Known: tc.known, LowerBound: tc.floor}, m)
		})
	}
}
