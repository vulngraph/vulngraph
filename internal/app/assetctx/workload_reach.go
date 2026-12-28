package assetctx

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// noPodsWhy is why a workload with no pod in the inventory has an unmeasured
// blast radius.
const noPodsWhy = "a workload's reach is that of its pods, and none of its pods is in the inventory"

// podEdgeType labels the derived edge from a workload to each of its pods in a
// WorkloadReach result. The graph holds no such edge: the link is the pod's
// owner metadata.
const podEdgeType = "has_pod"

// WorkloadReach reads what a Kubernetes workload reaches for the asset page.
// The workload row has no outgoing edges, so its reach is the union of its
// pods' reach, the same pods the investigation bundle walks.
type WorkloadReach struct {
	reader *workloadReader
}

func NewWorkloadReach(g WorkloadGraph) *WorkloadReach {
	return &WorkloadReach{reader: &workloadReader{graph: g}}
}

// WorkloadReach returns the workload's reach, walking each pod in direction dir
// (outward or the attack walk) to depth hops, and how many pods were walked. ok is false for an asset that is not a
// workload. The result holds the workload, its pods and everything they reach;
// Truncated is set when a pod walk was cut short or the workload has more pods
// than are walked. An unreadable pod list or a failed pod walk (asset.ErrWorkloadPods,
// asset.ErrWorkloadWalk) is an error, never an empty reach.
func (w *WorkloadReach) WorkloadReach(ctx context.Context, seed asset.Asset, depth int, dir asset.Direction) (br asset.BlastRadius, pods int, ok bool, err error) {
	if !isWorkload(seed) {
		return asset.BlastRadius{}, 0, false, nil
	}
	list, total, err := w.reader.pods(ctx, seed)
	if err != nil {
		return asset.BlastRadius{}, 0, true, fmt.Errorf("WorkloadReach: %w: %w", asset.ErrWorkloadPods, err)
	}
	if len(list) == 0 {
		// No pod to walk: what the workload reaches is not recorded, which
		// is unmeasured, never a reach of 0.
		return asset.BlastRadius{}, 0, true, fmt.Errorf("WorkloadReach: %w: %w", asset.ErrWorkloadNoPods, &asset.BlastUnwalkableError{Type: seed.Type, Why: noPodsWhy})
	}
	reach, truncated, edges, podFloor, err := w.reader.reach(ctx, list, func(ctx context.Context, id string) (asset.BlastRadius, error) {
		return w.reader.graph.BlastRadiusDir(ctx, id, depth, dir)
	})
	if err != nil {
		return asset.BlastRadius{}, 0, true, fmt.Errorf("WorkloadReach: %w: %w", asset.ErrWorkloadWalk, err)
	}
	br = asset.BlastRadius{SeedID: seed.ID, MaxDepth: depth + 1, Truncated: truncated || total > len(list), Assets: []asset.Asset{seed}}
	br.Assets = append(br.Assets, list...)
	br.Assets = append(br.Assets, reach...)
	for _, p := range list {
		br.Edges = append(br.Edges, asset.Edge{SrcID: seed.ID, DstID: p.ID, EdgeType: podEdgeType})
		br.Via = append(br.Via, p.ID)
	}
	br.Edges = append(br.Edges, edges...)
	// The pods' own floors (a pod running as a role the inventory does not
	// hold) are named beside what the union's assets show.
	br.LowerBound = graphschema.BlastLowerBoundJoin(asset.BlastLowerBoundOfWalk(br.Assets, br.Edges), podFloor)
	return br, len(list), true, nil
}
