package enrich

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// WorkloadExposureReader reads workloads' exposure tiers by id in one batch,
// by the rule the finding detail uses. asset.Service implements it.
type WorkloadExposureReader interface {
	ExposureAssessByIDs(ctx context.Context, ids []string) (map[string]asset.ExposureAssessment, error)
}

// workloadExposureOp keys the page memo's per-workload exposure answers.
const workloadExposureOp = "exposure_assess_by_ids"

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
	var unreached []string
	for _, id := range ids {
		hops, known, err := s.Reach.InternetHops(ctx, id)
		if err != nil || !known {
			unknown = true
			continue
		}
		if hops >= 0 {
			return true, false, nil
		}
		unreached = append(unreached, id)
	}
	confirmed := s.unreachableConfirmed(ctx, unreached)
	for _, id := range unreached {
		if !confirmed[id] {
			unknown = true
		}
	}
	return false, unknown, nil
}

// unreachableConfirmed reports, per id, whether the workload's own exposure
// read agrees with an unreachable walk. The ids the page has not read yet are
// read in one batch, and each answer is shared with the rest of the page. No
// reader, or a failed read, confirms nothing.
func (s SupplyChainExposure) unreachableConfirmed(ctx context.Context, ids []string) map[string]bool {
	out := make(map[string]bool, len(ids))
	if s.Exposure == nil || len(ids) == 0 {
		return out
	}
	var missing []string
	for _, id := range ids {
		if a, ok := pageCached[asset.ExposureAssessment](ctx, s.Exposure, workloadExposureOp, id); ok {
			out[id] = confirmsUnreachable(a.Tier, a.Why, true)
			continue
		}
		missing = append(missing, id)
	}
	if len(missing) == 0 {
		return out
	}
	got, err := s.Exposure.ExposureAssessByIDs(ctx, missing)
	if err != nil {
		return out
	}
	for _, id := range missing {
		a, ok := got[id]
		if !ok {
			continue
		}
		pageKeep(ctx, s.Exposure, workloadExposureOp, id, a)
		out[id] = confirmsUnreachable(a.Tier, a.Why, true)
	}
	return out
}
