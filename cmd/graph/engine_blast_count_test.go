package main

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
)

type stubBlastCounter struct {
	n          int
	lowerBound string
	err        error
}

func (s stubBlastCounter) BlastRadiusMeasure(context.Context, string, int) (int, string, error) {
	return s.n, s.lowerBound, s.err
}

func TestEngineBlastCounter(t *testing.T) {
	ctx := context.Background()

	n, err := engineBlastCounter{stubBlastCounter{n: 9}}.BlastRadiusCount(ctx, "r", 3)
	require.NoError(t, err)
	require.Equal(t, 9, n)

	n, lowerBound, err := engineBlastCounter{stubBlastCounter{n: 2, lowerBound: "grants not modelled"}}.BlastRadiusMeasure(ctx, "r", 3)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Equal(t, "grants not modelled", lowerBound, "the engine's lower bound reaches enrichment")

	_, err = engineBlastCounter{stubBlastCounter{err: fmt.Errorf("walk: %w", graphstore.ErrBlastSeedMissing)}}.BlastRadiusCount(ctx, "r", 3)
	require.ErrorIs(t, err, enrich.ErrBlastSeedUnloaded)
	require.ErrorIs(t, err, graphstore.ErrBlastSeedMissing)

	other := errors.New("engine down")
	_, err = engineBlastCounter{stubBlastCounter{err: other}}.BlastRadiusCount(ctx, "r", 3)
	require.ErrorIs(t, err, other)
	require.NotErrorIs(t, err, enrich.ErrBlastSeedUnloaded)
}
