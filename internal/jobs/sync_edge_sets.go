package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// edgeSetStore reads a source's stored edges of one type and retires the ones a
// complete edge set no longer holds. *asset.Service satisfies it.
type edgeSetStore interface {
	EdgesOutBatch(ctx context.Context, srcIDs []string, edgeType string) ([]asset.Edge, error)
	RetireSupersededEdges(ctx context.Context, edges []asset.Edge, before time.Time) error
}

// retireSupersededEdges retires every stored edge of a source and type the
// collector claimed complete (collect.Result.CompleteEdgeSets) that this
// sweep's edges leave out: an ECS service's runs_image edge to an image of an
// earlier deployment. Without it the superseded edge stays traversable for the
// edge freshness window and the old image reads as running. Only versions
// older than before (this sweep's start) are removed. It returns how many
// edges it retired.
func retireSupersededEdges(ctx context.Context, store edgeSetStore, res collect.Result, before time.Time) (int, error) {
	if len(res.CompleteEdgeSets) == 0 {
		return 0, nil
	}
	current := make(map[collect.EdgeSet]map[string]bool, len(res.CompleteEdgeSets))
	srcsByType := map[string][]string{}
	for _, set := range res.CompleteEdgeSets {
		if _, dup := current[set]; dup {
			continue
		}
		current[set] = map[string]bool{}
		srcsByType[set.EdgeType] = append(srcsByType[set.EdgeType], set.SrcID)
	}
	for _, e := range res.Edges {
		if dsts, ok := current[collect.EdgeSet{SrcID: e.SrcID, EdgeType: e.EdgeType}]; ok {
			dsts[e.DstID] = true
		}
	}
	var superseded []asset.Edge
	for edgeType, srcs := range srcsByType {
		for start := 0; start < len(srcs); start += imageEdgeBatch {
			stored, err := store.EdgesOutBatch(ctx, srcs[start:min(start+imageEdgeBatch, len(srcs))], edgeType)
			if err != nil {
				return 0, fmt.Errorf("retireSupersededEdges: read %s: %w", edgeType, err)
			}
			for _, e := range stored {
				if !current[collect.EdgeSet{SrcID: e.SrcID, EdgeType: e.EdgeType}][e.DstID] {
					superseded = append(superseded, e)
				}
			}
		}
	}
	if len(superseded) == 0 {
		return 0, nil
	}
	if err := store.RetireSupersededEdges(ctx, superseded, before); err != nil {
		return 0, fmt.Errorf("retireSupersededEdges: %w", err)
	}
	return len(superseded), nil
}
