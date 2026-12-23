package main

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type edgeTierRepo struct {
	asset.Repo
	props map[string]string
}

func (r edgeTierRepo) EdgesOut(context.Context, string, string) ([]asset.Edge, error) {
	return []asset.Edge{{EdgeType: "exposed_to_internet", Properties: r.props}}, nil
}

// A possible-tier exposure is internet-facing to the drift analyst; only an
// observed none is not.
func TestDriftFacts_PossibleTierIsInternetFacing(t *testing.T) {
	for name, tc := range map[string]struct {
		props map[string]string
		want  bool
	}{
		"confirmed": {map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}, true},
		"possible":  {map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}, true},
		"untiered":  {nil, true},
		"none":      {map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessNone}, false},
	} {
		t.Run(name, func(t *testing.T) {
			d := driftFacts{assets: asset.NewService(edgeTierRepo{props: tc.props})}
			got, err := d.Exposure(t.Context(), []string{"lb-1"})
			require.NoError(t, err)
			assert.Equal(t, tc.want, got["lb-1"])
		})
	}
}
