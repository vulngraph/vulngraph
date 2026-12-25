package main

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/assetctx"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// workloadBlaster answers a workload controller's blast radius through its
// pods. assetctx.WorkloadBlast implements it.
type workloadBlaster interface {
	WorkloadBlastRadius(ctx context.Context, id, assetType string) (asset.BlastRadius, bool, error)
}

// workloadAwareBlast is the reasoner's and the finding page's blast walk: a
// workload controller's is its pods' reach, as the asset page and MCP count
// it; every other seed is walked by inner.
type workloadAwareBlast struct {
	respond.BlastRadiusProvider
	workloads workloadBlaster
}

func (w workloadAwareBlast) BlastRadius(ctx context.Context, seedID string, maxDepth int) (asset.BlastRadius, error) {
	br, ok, err := w.workloads.WorkloadBlastRadius(ctx, seedID, "")
	if err != nil {
		return asset.BlastRadius{}, fmt.Errorf("BlastRadius: %w", err)
	}
	if ok {
		return br, nil
	}
	br, err = w.BlastRadiusProvider.BlastRadius(ctx, seedID, maxDepth)
	if err != nil {
		return br, fmt.Errorf("BlastRadius: %w", err)
	}
	return br, nil
}

// newWorkloadBlast is the workload walk over the asset service.
func newWorkloadBlast(assets *asset.Service) *assetctx.WorkloadBlast {
	return assetctx.NewWorkloadBlast(assets, assetctx.NewWorkloadReach(assets))
}
