package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
)

// blastCounter is the graph engine's blast-radius count.
// *graphstore.Service satisfies it.
type blastCounter interface {
	BlastRadiusCount(ctx context.Context, seedID string, depth int) (int, error)
}

// engineBlastCounter feeds enrich.BlastRadius the engine count and renames
// graphstore's "seed outside the loaded topology" to enrich's own sentinel, so
// enrich needs no graphstore import.
type engineBlastCounter struct{ graph blastCounter }

func (c engineBlastCounter) BlastRadiusCount(ctx context.Context, seedID string, depth int) (int, error) {
	n, err := c.graph.BlastRadiusCount(ctx, seedID, depth)
	if errors.Is(err, graphstore.ErrBlastSeedMissing) {
		return 0, fmt.Errorf("BlastRadiusCount: %w: %w", enrich.ErrBlastSeedUnloaded, err)
	}
	if err != nil {
		return 0, fmt.Errorf("BlastRadiusCount: %w", err)
	}
	return n, nil
}
