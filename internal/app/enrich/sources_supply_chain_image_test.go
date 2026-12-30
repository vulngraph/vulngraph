package enrich

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func TestImageSupplyChainExposure(t *testing.T) {
	f := finding.Finding{Source: "supply_chain", Type: "vulnerable_dependency", ResourceType: "container_image", ResourceID: "img", CheckID: "CVE-2099-0001"}
	g := fakeLineage{
		into: map[string][]asset.Edge{"img": {{SrcID: "workload", SrcType: "k8s_pod", DstID: "img", DstType: "container_image", EdgeType: "runs_image"}}},
		from: map[string][]asset.Edge{"workload": {{SrcID: "workload", DstID: "internet", EdgeType: "exposed_to_internet"}}},
	}
	covered := asset.WorkloadInventory{Sources: 1}
	gap := asset.WorkloadInventory{Sources: 1, Unread: []asset.UnreadRuntime{{ID: "runtime-1", Type: "unknown"}}}
	s := SupplyChainExposure{Graph: g, Inventory: &fakeInventory{inv: covered}}
	factor, ok, err := s.Evaluate(context.Background(), f)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 20, factor.Points)
	require.Equal(t, ThresholdPipeline, factor.Floor)
	class, _ := assessMustFix(context.Background(), f, asset.Asset{}, nil, nil, s, nil, nil, time.Now())
	require.Equal(t, MustFixElevated, class)
	f.KnownExploited = true
	class, _ = assessMustFix(context.Background(), f, asset.Asset{}, nil, nil, s, nil, nil, time.Now())
	require.Equal(t, MustFixElevated, class)

	f.KnownExploited = false
	g.from["workload"] = nil
	s.Graph = g
	s.Reach = fakeReach{hops: reachNone, ok: true}
	s.Exposure = unexposedWorkloads
	factor, ok, err = s.Evaluate(context.Background(), f)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 10, factor.Points)
	class, _ = assessMustFix(context.Background(), f, asset.Asset{}, nil, nil, s, nil, nil, time.Now())
	require.Equal(t, MustFixContained, class)
	f.KnownExploited = true
	class, _ = assessMustFix(context.Background(), f, asset.Asset{}, nil, nil, s, nil, nil, time.Now())
	require.Equal(t, MustFixElevated, class)
	f.KnownExploited = false
	s.Inventory = &fakeInventory{inv: gap}
	class, _ = assessMustFix(context.Background(), f, asset.Asset{}, nil, nil, s, nil, nil, time.Now())
	require.Empty(t, class)

	s.Graph = fakeLineage{}
	factor, ok, err = s.Evaluate(context.Background(), f)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, unknownDeployPoints, factor.Points)
	s.Inventory = &fakeInventory{inv: covered}
	_, ok, err = s.Evaluate(context.Background(), f)
	require.NoError(t, err)
	require.False(t, ok)
	f.KnownExploited = true
	class, _ = assessMustFix(context.Background(), f, asset.Asset{}, nil, nil, s, nil, nil, time.Now())
	require.Equal(t, MustFixElevated, class)
	kev, ok, err := (KEV{Deploy: s}).Evaluate(context.Background(), f)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, ThresholdHigh, kev.Floor)
	f.Type = "coverage"
	_, ok, err = s.Evaluate(context.Background(), f)
	require.NoError(t, err)
	require.False(t, ok)
}

func TestImageKEVDistroDownratedAcrossDeploymentStates(t *testing.T) {
	f := finding.Finding{Source: "supply_chain", ResourceType: "container_image", ResourceID: "img", KnownExploited: true, Metadata: map[string]string{finding.DistroSeverityKey: "unimportant"}}
	for _, tc := range []struct {
		name     string
		graph    fakeLineage
		reach    ReachProvider
		deployed bool
		exposed  bool
		state    asset.DeployState
	}{
		{name: "absent", graph: fakeLineage{}, state: asset.DeployAbsent},
		{name: "exposed", graph: fakeLineage{into: map[string][]asset.Edge{"img": {{SrcID: "workload", SrcType: "k8s_pod", DstID: "img", DstType: "container_image", EdgeType: "runs_image"}}}, from: map[string][]asset.Edge{"workload": {{SrcID: "workload", DstID: "internet", EdgeType: "exposed_to_internet"}}}}, deployed: true, exposed: true, state: asset.DeployDeployed},
		{name: "not exposed", graph: fakeLineage{into: map[string][]asset.Edge{"img": {{SrcID: "workload", SrcType: "k8s_pod", DstID: "img", DstType: "container_image", EdgeType: "runs_image"}}}}, reach: fakeReach{hops: reachNone, ok: true}, deployed: true, state: asset.DeployDeployed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := SupplyChainExposure{Graph: tc.graph, Reach: tc.reach, Exposure: unexposedWorkloads, Inventory: &fakeInventory{inv: asset.WorkloadInventory{Sources: 1}}}
			deployed, exposed, _, _, state, err := s.ImageDeploy(context.Background(), f.ResourceID)
			require.NoError(t, err)
			require.Equal(t, tc.deployed, deployed)
			require.Equal(t, tc.exposed, exposed)
			require.Equal(t, tc.state, state)
			class, reason := imageSupplyChainMustFix(context.Background(), f, s)
			require.Equal(t, MustFixElevated, class)
			require.Contains(t, reason, "unimportant")
		})
	}
}

func TestImageAdvisoryClassification(t *testing.T) {
	ctx := context.Background()
	f := finding.Finding{Source: "supply_chain", ResourceType: "container_image", ResourceID: "image/example", CheckID: "MAL-2099-1", KnownExploited: true}
	floor, ok, err := (CriticalFloor{}).Evaluate(ctx, f)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, ThresholdPage, floor.Floor)
	class, reason := imageSupplyChainMustFix(ctx, f, nil)
	require.Equal(t, MustFixElevated, class)
	require.Equal(t, maliciousPackageEvidence, reason)
	factor, ok, err := (KEV{}).Evaluate(ctx, f)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, ThresholdPage, factor.Floor)

	f.CheckID, f.KnownExploited, f.Severity = "CVE-2099-1", false, finding.SeverityInfo
	class, _ = imageSupplyChainMustFix(ctx, f, nil)
	require.Equal(t, MustFixRoutine, class)
	f.Severity, f.Title = finding.SeverityHigh, "Only on Windows hosts"
	require.Equal(t, "Windows", advisoryPlatform(f))
	severity, detail, limited := platformLimitedSeverity(f)
	require.True(t, limited)
	require.Equal(t, finding.SeverityMedium, severity)
	require.Contains(t, detail, "this image")
	class, reason = imageSupplyChainMustFix(ctx, f, nil)
	require.Empty(t, class)
	require.Contains(t, reason, "Windows")
}

func TestImageKEVAbsentSaysImage(t *testing.T) {
	f := finding.Finding{Source: "supply_chain", ResourceType: "container_image", ResourceID: "image/example", KnownExploited: true}
	s := SupplyChainExposure{Graph: fakeLineage{}, Inventory: &fakeInventory{inv: asset.WorkloadInventory{Sources: 1}}}
	factor, ok, err := (KEV{Deploy: s}).Evaluate(context.Background(), f)
	require.NoError(t, err)
	require.True(t, ok)
	require.Contains(t, factor.Detail, "runs the image")
}

type errImageDeploy struct{ SupplyChainExposure }

func (errImageDeploy) ImageDeploy(context.Context, string) (bool, bool, bool, bool, asset.DeployState, error) {
	return false, false, false, false, asset.DeployUnknown, errors.New("store unavailable")
}

func TestImageKEVElevatedWhenLineageUnavailableOrErrors(t *testing.T) {
	ctx := context.Background()
	f := finding.Finding{Source: "supply_chain", Type: "vulnerable_dependency", ResourceType: "container_image", ResourceID: "image/example", CheckID: "CVE-2099-0001", KnownExploited: true}

	class, reason := imageSupplyChainMustFix(ctx, f, nil)
	require.Equal(t, MustFixElevated, class)
	require.Contains(t, reason, "unmeasured")

	class, reason = imageSupplyChainMustFix(ctx, f, errImageDeploy{})
	require.Equal(t, MustFixElevated, class)
	require.Contains(t, reason, "could not be read")

	f.Metadata = map[string]string{finding.DistroSeverityKey: "unimportant"}
	class, reason = imageSupplyChainMustFix(ctx, f, nil)
	require.Equal(t, MustFixElevated, class)
	require.Contains(t, reason, "unimportant")
}
