package enrich

import (
	"context"
	"errors"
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

func (w workloadTier) ExposureAssessByID(context.Context, string) (string, asset.ExposureUnknown, error) {
	return w.tier, w.why, w.err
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
