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

const testFloor = "data-plane grants are not modelled"

// floorCounter is an engine count that is only a floor.
type floorCounter int

func (c floorCounter) BlastRadiusCount(context.Context, string, int) (int, error) { return int(c), nil }

func (c floorCounter) BlastRadiusMeasure(context.Context, string, int) (int, string, error) {
	return int(c), testFloor, nil
}

// floorWalk is a ClickHouse walk holding an AWS role: same-account assets
// whose breakdown would discount a full count.
type floorWalk struct{ n int }

func (w floorWalk) BlastRadius(_ context.Context, seedID string, _ int) (asset.BlastRadius, error) {
	assets := []asset.Asset{{ID: seedID, Type: "iam_role", AccountID: "1"}}
	for i := 0; i < w.n; i++ {
		assets = append(assets, asset.Asset{ID: string(rune('a' + i)), Type: "secretsmanager_secret", AccountID: "1"})
	}
	return asset.BlastRadius{SeedID: seedID, Assets: assets, LowerBound: testFloor}, nil
}

// A role's blast below the threshold is a floor, not a small blast: its
// privilege-escalation path is held at elevated, never routine "without the
// blast radius to promote it", and the reason names the floor. A floor at the
// threshold is a real blast and still counts as one.
func TestAssessMustFix_LowerBoundBlastIsNeverSmall(t *testing.T) {
	now := time.Now()
	seed := asset.Asset{ID: "role", Type: "iam_role", Provider: asset.ProviderAWS, LastSeen: now,
		Metadata: map[string]string{"trust_entry": "service"}}
	f := finding.Finding{ID: "f", Source: "cspm", Type: "ciem_privesc", CheckID: "aws-privesc-15",
		ResourceID: seed.ID, ResourceType: "iam_role"}

	class, reason := assessMustFix(t.Context(), f, seed, nil, floorCounter(1), nil, nil, nil, now)
	assert.Equal(t, MustFixElevated, class, "a floor of 1 says nothing about whether the blast is small")
	assert.Contains(t, reason, "blast radius unmeasured beyond a floor of 1")
	assert.Contains(t, reason, testFloor)

	class, reason = assessMustFix(t.Context(), f, seed, nil, floorCounter(0), nil, nil, nil, now)
	assert.Equal(t, MustFixElevated, class, "a floor of 0 is no measurement either")
	assert.Contains(t, reason, "blast radius unmeasured: "+testFloor, "the reason says why it is unmeasured")
	assert.NotContains(t, reason, "floor of 0", "a floor of 0 bounds nothing, so it is not named")

	class, _ = assessMustFix(t.Context(), f, seed, nil, fixedBlast(1), nil, nil, nil, now)
	assert.Equal(t, MustFixRoutine, class, "a full count of 1 is an answer")

	class, reason = assessMustFix(t.Context(), f, seed, nil, floorCounter(mustFixBlastThreshold), nil, nil, nil, now)
	assert.Equal(t, MustFixElevated, class, "a floor at the threshold is real blast")
	assert.Contains(t, reason, "blast radius at least 5")
}

// The score's blast factor reads a floor on what it reached and says so; it
// never applies a same-account discount to it, since what it misses may sit in
// any account.
func TestBlastRadius_LowerBoundScoresWithoutDiscount(t *testing.T) {
	f := finding.Finding{ResourceID: "role", ResourceType: "iam_role"}
	floor, applied, err := BlastRadius{Provider: floorWalk{n: 12}}.Evaluate(t.Context(), f)
	require.NoError(t, err)
	require.True(t, applied)
	assert.Equal(t, 16, floor.Points, "12 reached, scored undiscounted")
	assert.Contains(t, floor.Detail, "at least 12")
	assert.Contains(t, floor.Detail, testFloor)

	engine, _, err := BlastRadius{Sweep: coveredSweep{}, Counter: floorCounter(2)}.Evaluate(t.Context(), f)
	require.NoError(t, err)
	assert.Contains(t, engine.Detail, "at least 2", "the engine's floor reaches the factor")

	n, lowerBound, err := BlastRadius{Sweep: coveredSweep{}, Counter: floorCounter(2)}.BlastRadiusMeasure(t.Context(), "role", blastDepth)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, testFloor, lowerBound, "must-fix reads the floor through the scoring walk")
}
