package enrich

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// possibleExposureSafety answers HasExposureEdge from a real asset service over
// one exposed_to_internet edge of the given properties.
type possibleExposureSafety struct {
	fakeSafetyProvider
	svc *asset.Service
}

func (p possibleExposureSafety) HasExposureEdge(ctx context.Context, id string) (bool, error) {
	return p.svc.HasExposureEdge(ctx, id)
}

type edgeTierRepo struct {
	asset.Repo
	props map[string]string
}

func (r edgeTierRepo) EdgesOut(context.Context, string, string) ([]asset.Edge, error) {
	return []asset.Edge{{EdgeType: "exposed_to_internet", Properties: r.props}}, nil
}

// An internet-facing load balancer with no dependents is a possible-tier
// exposure: it must not be promoted to "safe" and onto the Start-here list.
// Even unexposed, its zero dependents measured nothing (DNS outside the
// connected zones, CDN origins and ingress hostnames carry no edge to it), so
// it reads caution, never safe.
func TestAssessSafety_PossibleTierExposureIsNeverSafe(t *testing.T) {
	now := time.Date(2026, 7, 7, 0, 0, 0, 0, time.UTC)
	fnd := finding.Finding{ResourceID: "lb-1", ResourceType: "load_balancer"}
	seed := asset.Asset{ID: "lb-1", LastSeen: now.Add(-time.Hour), Tags: map[string]string{"env": "dev"}}
	for name, tc := range map[string]struct {
		props map[string]string
		class string
	}{
		"possible": {map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}, SafetyRisky},
		"untiered": {nil, SafetyRisky},
		"none":     {map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessNone}, SafetyCaution},
	} {
		t.Run(name, func(t *testing.T) {
			p := possibleExposureSafety{fakeSafetyProvider{seed: seed}, asset.NewService(edgeTierRepo{props: tc.props})}
			require.Equal(t, tc.class, assessSafety(context.Background(), p, noPath, fnd, seed, now).Class)
		})
	}
}
