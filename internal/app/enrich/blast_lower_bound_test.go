package enrich

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/graphschema"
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

	// A floor of 0 bounds nothing: the factor says unmeasured, as the page's
	// blast radius does, never "at least 0".
	for name, b := range map[string]BlastRadius{
		"walk":   {Provider: floorWalk{n: 0}},
		"engine": {Sweep: coveredSweep{}, Counter: floorCounter(0)},
	} {
		zero, applied, err := b.Evaluate(t.Context(), f)
		require.NoError(t, err, name)
		require.True(t, applied, name)
		assert.Zero(t, zero.Points, name)
		assert.Equal(t, "unmeasured: nothing modelled is reachable from it, but that is a lower bound: "+testFloor, zero.Detail, name)
	}

	n, lowerBound, err := BlastRadius{Sweep: coveredSweep{}, Counter: floorCounter(2)}.BlastRadiusMeasure(t.Context(), "role", blastDepth)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, testFloor, lowerBound, "must-fix reads the floor through the scoring walk")
}

// podWalks is a workload controller's walk through its pods.
type podWalks struct {
	br  asset.BlastRadius
	ok  bool
	err error
}

func (p podWalks) WorkloadBlastRadius(context.Context, string, string) (asset.BlastRadius, bool, error) {
	return p.br, p.ok, p.err
}

// A workload controller's finding was unmeasured (the controller row is a
// sink) while its asset page showed its pods' reach. The scoring walk now asks
// the same pods' walk first, and counts what they reach, never the pods.
func TestBlastRadius_WorkloadIsItsPodsReach(t *testing.T) {
	pods := podWalks{ok: true, br: asset.BlastRadius{SeedID: "deploy", Via: []string{"pod-1"},
		Assets: []asset.Asset{{ID: "deploy"}, {ID: "pod-1"}, {ID: "role-1"}, {ID: "secret-1"}}}}
	n, _, err := BlastRadius{Provider: floorWalk{n: 12}, Workloads: pods}.BlastRadiusMeasure(t.Context(), "deploy", blastDepth)
	require.NoError(t, err)
	assert.Equal(t, 2, n)

	n, _, err = BlastRadius{Provider: floorWalk{n: 12}, Workloads: podWalks{}}.BlastRadiusMeasure(t.Context(), "deploy", blastDepth)
	require.NoError(t, err)
	assert.Equal(t, 12, n, "anything else is walked as itself")

	_, _, err = BlastRadius{Provider: floorWalk{n: 12}, Workloads: podWalks{ok: true, err: errors.New("pods unread")}}.BlastRadiusMeasure(t.Context(), "deploy", blastDepth)
	require.Error(t, err, "an unread pod list is unmeasured, never the controller's own walk")

	// A pods' walk cut at its budget is a floor, like an identity gap.
	cut := pods
	cut.br.Truncated = true
	_, lowerBound, err := BlastRadius{Provider: floorWalk{n: 12}, Workloads: cut}.BlastRadiusMeasure(t.Context(), "deploy", blastDepth)
	require.NoError(t, err)
	assert.Equal(t, graphschema.BlastBudgetNote, lowerBound)

	// No pod yet is retryable: the finding is scored again once they arrive.
	_, _, err = BlastRadius{Provider: floorWalk{n: 12}, Workloads: podWalks{ok: true, err: fmt.Errorf("x: %w", asset.ErrWorkloadNoPods)}}.BlastRadiusMeasure(t.Context(), "deploy", blastDepth)
	require.ErrorIs(t, err, ErrSourceNotReady)
	assert.Empty(t, asset.BlastUnwalkableReason(err), "never a permanent unwalkable")
}
