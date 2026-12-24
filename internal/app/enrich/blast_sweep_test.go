package enrich

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// coveredSweep vouches for every engine count, as a sweep that just completed.
type coveredSweep struct{}

func (coveredSweep) BlastCorrelated(context.Context, string) error { return nil }

// staleSweep vouches for none: no current correlation sweep stands behind it.
type staleSweep struct{}

func (staleSweep) BlastCorrelated(context.Context, string) error {
	return &asset.BlastStaleError{Why: asset.StaleNoSweep}
}

// staleBlast is a blast walk (ClickHouse or engine count) whose sweep is stale.
type staleBlast struct{}

func (staleBlast) BlastRadius(_ context.Context, seedID string, _ int) (asset.BlastRadius, error) {
	return asset.BlastRadius{SeedID: seedID}, &asset.BlastStaleError{Why: asset.StaleNewAsset}
}

func (staleBlast) BlastRadiusCount(context.Context, string, int) (int, error) {
	return 0, &asset.BlastStaleError{Why: asset.StaleNoSweep}
}

// countingCounter is an engine count that records being asked.
type countingCounter struct {
	count int
	calls *int
}

func (c countingCounter) BlastRadiusCount(context.Context, string, int) (int, error) {
	*c.calls++
	return c.count, nil
}

// With no current correlation sweep behind the resource, the engine count is
// not asked: its topology is loaded from the same aged-out edges. The source
// is unmeasured and retried, never "0 reachable".
func TestBlastRadius_StaleSweepIsUnmeasured(t *testing.T) {
	f := finding.Finding{ID: "f", ResourceID: "role"}
	cases := []struct {
		name string
		src  BlastRadius
	}{
		{"engine count, stale sweep", BlastRadius{Sweep: staleSweep{}, Counter: fixedBlast(0), Provider: fakeBlast{count: 3}}},
		{"ClickHouse walk, stale sweep", BlastRadius{Provider: staleBlast{}}},
		{"no sweep gate: ClickHouse answers, and it is stale", BlastRadius{Counter: fixedBlast(0), Provider: staleBlast{}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			factor, applied, err := c.src.Evaluate(t.Context(), f)
			require.ErrorIs(t, err, asset.ErrBlastStale)
			require.ErrorIs(t, err, ErrSourceNotReady, "it clears once a sweep covers the resource, so it is retried")
			assert.False(t, applied)
			assert.Zero(t, factor.Points)
		})
	}

	t.Run("no sweep gate never trusts the engine count", func(t *testing.T) {
		calls := 0
		src := BlastRadius{Counter: countingCounter{count: 40, calls: &calls}, Provider: fakeBlast{count: 3}}
		n, err := src.BlastRadiusCount(t.Context(), "role", blastDepth)
		require.NoError(t, err)
		assert.Zero(t, calls, "an unvouched engine count is not asked")
		assert.Equal(t, 3, n, "the ClickHouse walk answers")
	})

	t.Run("a covering sweep asks the engine", func(t *testing.T) {
		calls := 0
		src := BlastRadius{Sweep: coveredSweep{}, Counter: countingCounter{count: 2, calls: &calls}, Provider: fakeBlast{count: 3}}
		n, err := src.BlastRadiusCount(t.Context(), "role", blastDepth)
		require.NoError(t, err)
		assert.Equal(t, 1, calls)
		assert.Equal(t, 2, n)
	})
}

// A privilege-escalation path whose blast no current sweep measured is never
// routine on that unmeasured blast; one whose blast was measured small stays
// routine.
func TestAssessMustFix_StaleBlastIsNeverRoutine(t *testing.T) {
	now := time.Now()
	seed := asset.Asset{ID: "role", Type: "iam_role", Provider: asset.ProviderAWS, LastSeen: now,
		Metadata: map[string]string{"trust_entry": "service"}}
	f := finding.Finding{ID: "f", Source: "cspm", Type: "ciem_privesc", CheckID: "aws-privesc-15",
		ResourceID: seed.ID, ResourceType: "iam_role",
		Metadata: map[string]string{finding.EscalationKey: finding.EscalationUnknown}}

	class, reason := assessMustFix(t.Context(), f, seed, nil, staleBlast{}, nil, nil, nil, now)
	assert.Equal(t, MustFixElevated, class)
	assert.Contains(t, reason, blastStaleDetail)

	class, _ = assessMustFix(t.Context(), f, seed, nil, fixedBlast(1), nil, nil, nil, now)
	assert.Equal(t, MustFixRoutine, class, "a measured small blast is an answer")
}
