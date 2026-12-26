package assetctx

import (
	"context"
	"errors"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// WorkloadSeedReader reads a blast seed's inventory row. asset.Service
// implements it.
type WorkloadSeedReader interface {
	Get(ctx context.Context, id string) (asset.Asset, error)
}

// WorkloadBlast is a workload controller's attack blast radius as every
// surface counts it: what its pods reach (WorkloadReach), the pods not
// counted. The controller row has no identity of its own, so walked as itself
// it is a sink and reads unmeasured. The finding pages, enrichment and the
// reasoner ask it before their own walk, so a workload's finding is not
// unmeasured while its asset page shows a number.
type WorkloadBlast struct {
	seeds WorkloadSeedReader
	reach *WorkloadReach
}

func NewWorkloadBlast(seeds WorkloadSeedReader, reach *WorkloadReach) *WorkloadBlast {
	return &WorkloadBlast{seeds: seeds, reach: reach}
}

// WorkloadBlastRadius returns the attack walk of a workload controller's pods.
// assetType is the seed's type when the caller holds its row ("" reads it).
// ok is false for any other asset, or one not in the inventory, which the
// caller then walks as itself. A seed whose row cannot be read is an error,
// never "not a workload".
func (w *WorkloadBlast) WorkloadBlastRadius(ctx context.Context, id, assetType string) (asset.BlastRadius, bool, error) {
	if assetType != "" && !workloadTypes[assetType] {
		return asset.BlastRadius{}, false, nil
	}
	// A current row the caller holds (asset.WithCurrentRow) is the seed; only
	// without one is it read.
	seed, held := asset.CurrentRow(ctx, id)
	if !held {
		var err error
		seed, err = w.seeds.Get(ctx, id)
		if errors.Is(err, asset.ErrNotFound) {
			return asset.BlastRadius{}, false, nil
		}
		if err != nil {
			return asset.BlastRadius{}, false, fmt.Errorf("WorkloadBlastRadius: seed: %w", err)
		}
	}
	br, _, ok, err := w.reach.WorkloadReach(ctx, seed, graphschema.BlastDepthFor("k8s_pod"), asset.DirAttack)
	if err != nil {
		return asset.BlastRadius{}, true, fmt.Errorf("WorkloadBlastRadius: %w", err)
	}
	return br, ok, nil
}
