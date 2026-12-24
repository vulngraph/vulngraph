package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
)

// blastCounter is the graph engine's blast-radius count with its lower-bound
// reason. *graphstore.Service satisfies it.
type blastCounter interface {
	BlastRadiusMeasure(ctx context.Context, seedID string, depth int) (int, string, error)
}

// engineBlastCounter feeds enrich.BlastRadius the engine count and renames
// graphstore's "seed outside the loaded topology" to enrich's own sentinel, so
// enrich needs no graphstore import.
type engineBlastCounter struct{ graph blastCounter }

func (c engineBlastCounter) BlastRadiusCount(ctx context.Context, seedID string, depth int) (int, error) {
	n, _, err := c.BlastRadiusMeasure(ctx, seedID, depth)
	return n, err
}

// BlastRadiusMeasure is BlastRadiusCount with the count's lower-bound reason
// (enrich.BlastRadiusMeasurer).
func (c engineBlastCounter) BlastRadiusMeasure(ctx context.Context, seedID string, depth int) (int, string, error) {
	n, lowerBound, err := c.graph.BlastRadiusMeasure(ctx, seedID, depth)
	if errors.Is(err, graphstore.ErrBlastSeedMissing) {
		return 0, "", fmt.Errorf("BlastRadiusCount: %w: %w", enrich.ErrBlastSeedUnloaded, err)
	}
	if err != nil {
		return 0, "", fmt.Errorf("BlastRadiusCount: %w", err)
	}
	return n, lowerBound, nil
}
