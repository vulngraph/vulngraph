package enrich

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type fakePopulation int64

func (f fakePopulation) NodeCount() int64 { return int64(f) }

type countingBlast struct {
	calls atomic.Int32
	count int
}

func (c *countingBlast) BlastRadius(context.Context, string, int) (asset.BlastRadius, error) {
	c.calls.Add(1)
	return asset.BlastRadius{Assets: make([]asset.Asset, c.count)}, nil
}

var errSeedMissing = errors.New("seed not in graph")

// While the graph holds no nodes every seed misses, so the blast radius is
// unknown: it must not run the ClickHouse walk per finding, and it must not
// read as a zero-asset reach.
func TestBlastRadius_EmptyGraphIsUnmeasuredWithoutClickHouseWalk(t *testing.T) {
	ch := &countingBlast{count: 12}
	src := BlastRadius{Provider: ch, Sweep: coveredSweep{}, Counter: fakeCounter{err: errSeedMissing}, Graph: fakePopulation(0)}

	_, applied, err := src.Evaluate(t.Context(), finding.Finding{ResourceID: "r-1"})
	require.ErrorIs(t, err, ErrSourceNotReady)
	require.False(t, applied)

	_, err = src.BlastRadiusCount(t.Context(), "r-1", 2)
	require.ErrorIs(t, err, ErrSourceNotReady, "must-fix classification must see an error, not zero")
	require.Zero(t, ch.calls.Load())

	svc := NewService(&fakeFindingWriter{}, &fakeSignalRepo{}, []Source{BaseSeverity{}, src})
	score, err := svc.Enrich(t.Context(), finding.Finding{ID: "f", ResourceID: "r-1", Severity: finding.SeverityHigh})
	require.NoError(t, err)
	require.Equal(t, []string{sourceBlastRadius}, score.Unmeasured)
	for _, factor := range score.Factors {
		require.NotEqual(t, sourceBlastRadius, factor.Source, "an unknown reach must not be scored as a measurement")
	}
}

// With a populated graph a missing seed still falls back to ClickHouse.
func TestBlastRadius_PopulatedGraphMissingSeedStillFallsBack(t *testing.T) {
	ch := &countingBlast{count: 5}
	src := BlastRadius{Provider: ch, Sweep: coveredSweep{}, Counter: fakeCounter{err: errSeedMissing}, Graph: fakePopulation(100)}

	_, applied, err := src.Evaluate(t.Context(), finding.Finding{ResourceID: "r-1"})
	require.NoError(t, err)
	require.True(t, applied)
	require.Equal(t, int32(1), ch.calls.Load())
}
