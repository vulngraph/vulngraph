package compliance

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/checks"
)

// A requirement that passes over a cloud with an excluded region passes, and
// names the region: the auditor export never reads as covering it.
func TestFramework_PassingRequirementNamesExcludedRegion(t *testing.T) {
	c := conn(connector.TypeAWS, &syncedAt)
	c.UnreachableRegions = []string{"me-south-1"}
	svc := NewService(fakeFindings{}, &fakeInventory{samples: []asset.Asset{evaluableSample(t, s3Public), evaluableSample(t, ec2IP)}},
		checks.Default(), &fakeConnectors{conns: []connector.Connector{c}}).WithRequirements(serviceCatalog(), &fakeOpen{})
	fs, err := svc.Framework(context.Background(), "fw")
	require.NoError(t, err)
	for _, r := range fs.Requirements {
		if r.ID != "R1" {
			continue
		}
		require.Equal(t, RequirementPassing, r.State, "a known gap no longer holds the requirement in cannot-pass")
		require.Equal(t, []string{"aws me-south-1 (unreachable)"}, r.ExcludedRegions)
		return
	}
	t.Fatal("R1 missing")
}

// A connector whose last sync excluded an unreachable region (so it no longer
// finishes partial) vouches for its cloud, and the cloud names the region it
// left out: controls evaluate over what was read, with the gap stated.
func TestCloudEvidence_ExcludedRegionIsANamedGapNotStale(t *testing.T) {
	now := syncedAt.Add(time.Hour)
	c := conn(connector.TypeAWS, &syncedAt)
	c.ID, c.Name = "c-1", "aws-staging"
	c.UnreachableRegions = []string{"me-south-1"}
	c.ExcludedRegions = []string{"ap-east-1"}

	got := cloudEvidence([]connector.Connector{c}, map[string]bool{"aws": true}, now)["aws"]
	require.False(t, got.Stale, "a known coverage gap does not hold every control in cannot-pass")
	require.Equal(t, []ExcludedRegion{
		{ConnectorID: "c-1", ConnectorName: "aws-staging", Region: "ap-east-1", Reason: ExcludedByAdmin},
		{ConnectorID: "c-1", ConnectorName: "aws-staging", Region: "me-south-1", Reason: ExcludedUnreachable},
	}, got.ExcludedRegions, "never presented as clean: each excluded region is named")

	disabled := c
	disabled.Enabled = false
	require.Empty(t, cloudEvidence([]connector.Connector{disabled}, map[string]bool{"aws": true}, now)["aws"].ExcludedRegions,
		"a disabled connector assesses nothing, so it excludes nothing")
}

// A connector still finishing partial for another reason stays stale even
// with an excluded region: the gap is named beside the staleness, never in
// place of it.
func TestCloudEvidence_ExcludedRegionDoesNotHideAPartialStreak(t *testing.T) {
	c := conn(connector.TypeAWS, &syncedAt)
	c.UnreachableRegions = []string{"me-south-1"}
	c.PartialStreak = connector.DefaultPartialStreakThreshold
	got := cloudEvidence([]connector.Connector{c}, map[string]bool{"aws": true}, syncedAt.Add(time.Hour))["aws"]
	require.True(t, got.Stale)
	require.Len(t, got.ExcludedRegions, 1)
}
