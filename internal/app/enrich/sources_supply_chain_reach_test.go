package enrich

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// workloadTier is a scripted WorkloadExposureReader: every workload reads tier.
type workloadTier struct {
	tier string
	why  asset.ExposureUnknown
	err  error
}

func (w workloadTier) ExposureAssessByIDs(_ context.Context, ids []string) (map[string]asset.ExposureAssessment, error) {
	if w.err != nil {
		return nil, w.err
	}
	out := map[string]asset.ExposureAssessment{}
	for _, id := range ids {
		out[id] = asset.ExposureAssessment{Tier: w.tier, Why: w.why}
	}
	return out, nil
}

// countedTier is workloadTier recording every batch it is asked for.
type countedTier struct {
	workloadTier
	calls [][]string
}

func (c *countedTier) ExposureAssessByIDs(ctx context.Context, ids []string) (map[string]asset.ExposureAssessment, error) {
	c.calls = append(c.calls, ids)
	return c.workloadTier.ExposureAssessByIDs(ctx, ids)
}

// Every workload a page's findings run on is read in one batch, once per page:
// a package on 200 unreachable pods costs one batched read, not one per pod,
// and the next finding on the same pods costs none.
func TestWorkloadExposure_ReadsTheWorkloadsOnceInOneBatch(t *testing.T) {
	var pods []string
	for i := range maxSupplyChainWorkloads {
		pods = append(pods, fmt.Sprintf("pod-%d", i))
	}
	tier := &countedTier{workloadTier: unexposedWorkloads}
	sc := SupplyChainExposure{Graph: fakeLineage{}, Reach: fakeReach{hops: reachNone, ok: true}, Exposure: tier}
	ctx := withPageMemo(context.Background())
	for range 2 {
		exposed, unknown, err := sc.workloadExposure(ctx, pods)
		require.NoError(t, err)
		require.False(t, exposed)
		require.False(t, unknown)
	}
	require.Len(t, tier.calls, 1, "one batched read for the page")
	require.Len(t, tier.calls[0], len(pods))

	failing := &countedTier{workloadTier: workloadTier{err: errors.New("ch down")}}
	sc.Exposure = failing
	_, unknown, err := sc.workloadExposure(withPageMemo(context.Background()), pods)
	require.NoError(t, err)
	require.True(t, unknown, "a failed batch confirms nothing")
}

// unexposedWorkloads confirms every unreachable walk: each workload's own
// exposure read is a known none.
var unexposedWorkloads = workloadTier{tier: asset.PublicAccessNone}

func TestPackageExposureUsesRuntimeReach(t *testing.T) {
	const pkg = "pkg:npm/example@1.0.0"
	lineage := containerWorkloadLineage(pkg, "image/sha256:example", "cluster/pod/app/web", false)
	tests := []struct {
		name             string
		reach            ReachProvider
		exposure         WorkloadExposureReader
		exposed, unknown bool
	}{
		{"ingress reaches pod", fakeReach{hops: 3, ok: true}, nil, true, false},
		{"complete graph finds no path", fakeReach{hops: reachNone, ok: true}, unexposedWorkloads, false, false},
		{"graph unavailable", nil, unexposedWorkloads, false, true},
		{"node absent from graph", fakeReach{ok: false}, unexposedWorkloads, false, true},
		{"lookup failed", fakeReach{err: errors.New("unavailable")}, unexposedWorkloads, false, true},
		// The walk's "no path" can predate the workload's row: it stands only
		// when the workload's own exposure read agrees.
		{"no path, row rewritten after the sweep", fakeReach{hops: reachNone, ok: true}, workloadTier{tier: asset.ExposureTierUnknown, why: asset.ExposureUnknownRewritten}, false, true},
		{"no path, exposure unreadable", fakeReach{hops: reachNone, ok: true}, workloadTier{err: errors.New("ch down")}, false, true},
		{"no path, no exposure reader", fakeReach{hops: reachNone, ok: true}, nil, false, true},
		{"no path, a type the rules do not evaluate", fakeReach{hops: reachNone, ok: true}, workloadTier{tier: asset.ExposureTierUnknown, why: asset.ExposureUnknownNotEvaluated}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sc := SupplyChainExposure{Graph: lineage, Reach: tt.reach, Exposure: tt.exposure}
			deployed, exposed, unknown, err := sc.PackageDeployExposure(context.Background(), pkg)
			require.NoError(t, err)
			require.True(t, deployed)
			require.Equal(t, tt.exposed, exposed)
			require.Equal(t, tt.unknown, unknown)
		})
	}
}
