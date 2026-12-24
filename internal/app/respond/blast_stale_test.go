package respond

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// staleSeedBlast answers like asset.Service with no current correlation
// sweep behind the seed: the seed alone and *asset.BlastStaleError.
type staleSeedBlast struct{ resolved int }

func (b *staleSeedBlast) BlastRadius(_ context.Context, seedID string, _ int) (asset.BlastRadius, error) {
	br := asset.BlastRadius{SeedID: seedID, Assets: []asset.Asset{{ID: seedID, Type: "iam_role"}}}
	return br, &asset.BlastStaleError{Why: asset.StaleNoSweep}
}

func (b *staleSeedBlast) ResolveID(_ context.Context, id string) (string, error) {
	b.resolved++
	return id, nil
}

// The finding context and the decision both read a stale walk as unmeasured
// with its reason, never as a measured "0 reachable assets".
func TestBlastRadiusFor_StaleSweepIsUnmeasuredWithReason(t *testing.T) {
	blast := &staleSeedBlast{}
	br, known := NewReadService(blast, nil, nil).blastRadiusFor(context.Background(), "role-1")
	require.False(t, known)
	require.NotEmpty(t, br.Assets, "the seed is kept: it carries the provenance")
	assert.Zero(t, blast.resolved, "the seed was found, so there is nothing to resolve")
	s := summarizeBlast(br, known, reachRisk{})
	assert.False(t, s.Known)
	assert.Contains(t, s.UnmeasuredReason, asset.StaleNoSweep)

	svc := NewService(
		fakeReasoner{plan: Plan{ActionClass: ClassRemediate, Summary: "tighten", Rationale: testRationale}},
		fakeGate{}, fakeConfidence{}, &staleSeedBlast{}, &fakeAudit{}, nil, nil, nil,
	)
	d, err := svc.Decide(context.Background(), finding.Finding{ID: "f", ResourceID: "role-1", ResourceType: "iam_role", Source: "cspm"})
	require.NoError(t, err)
	assert.False(t, d.BlastRadiusKnown)
	assert.Zero(t, d.BlastRadius)
}
