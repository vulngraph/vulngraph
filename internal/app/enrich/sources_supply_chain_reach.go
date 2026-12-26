package enrich

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// WorkloadExposureReader reads one workload's exposure tier by id, by the rule
// the finding detail uses. asset.Service implements it.
type WorkloadExposureReader interface {
	ExposureAssessByID(ctx context.Context, id string) (string, asset.ExposureUnknown, error)
}

// workloadExposure consults runtime nodes, so package reachability does not
// require projecting every installed package membership into the graph engine.
// A workload the walk reads as unreachable counts as unexposed only when its
// own exposure read agrees (confirmsUnreachable), as for the finding's own
// resource (exposureGatedReach); otherwise its exposure is unknown.
func (s SupplyChainExposure) workloadExposure(ctx context.Context, ids []string) (exposed, unknown bool, err error) {
	direct, err := s.lineage().AnyConfirmedExposure(ctx, ids)
	if err != nil {
		return false, true, err
	}
	if direct {
		return true, false, nil
	}
	if s.Reach == nil {
		return false, true, nil
	}
	for _, id := range ids {
		hops, known, err := s.Reach.InternetHops(ctx, id)
		if err != nil || !known {
			unknown = true
			continue
		}
		if hops >= 0 {
			return true, false, nil
		}
		if !s.unreachableConfirmed(ctx, id) {
			unknown = true
		}
	}
	return false, unknown, nil
}

// unreachableConfirmed reads the workload's exposure tier, once per page, and
// reports whether it agrees with an unreachable walk. No reader confirms
// nothing.
func (s SupplyChainExposure) unreachableConfirmed(ctx context.Context, id string) bool {
	if s.Exposure == nil {
		return false
	}
	got, err := pageRead(ctx, s.Exposure, "exposure_assess_by_id", id, nil, func() (tierRead, error) {
		t, why, err := s.Exposure.ExposureAssessByID(ctx, id)
		return tierRead{t, why}, err
	})
	return confirmsUnreachable(got.tier, got.why, err == nil)
}
