package respond

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/memory"
	"github.com/vulngraph/vulngraph/internal/policy"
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

// switchGate decides whatever d says at the time of the call.
type switchGate struct{ d policy.Decision }

func (g *switchGate) Evaluate(context.Context, policy.Input) (policy.Decision, error) {
	return g.d, nil
}

// switchBlast is a measured walk until stale is set, then the walk no
// current correlation sweep stands behind.
type switchBlast struct {
	fakeBlast
	stale bool
}

func (b *switchBlast) BlastRadius(ctx context.Context, id string, depth int) (asset.BlastRadius, error) {
	if b.stale {
		return asset.BlastRadius{SeedID: id, Assets: []asset.Asset{{ID: id}}}, &asset.BlastStaleError{Why: asset.StaleNoSweep}
	}
	return b.fakeBlast.BlastRadius(ctx, id, depth)
}

// A correlate outage changes a decision's blast membership (the walk returns
// the seed alone) though nothing about the resource changed. It must not
// spend an LLM call per finding, nor record, notify or cache a conclusion
// that moved for freshness alone; when the sweep recovers, the entry from
// before the outage is a cache hit again.
func TestDecide_StaleBlastIsAFreshnessChangeOnly(t *testing.T) {
	cache := newFakeCache()
	rsn := &countingReasoner{}
	blast := &switchBlast{fakeBlast: fakeBlast{n: 2}}
	audit, notifier := &fakeAudit{}, &fakeNotifier{}
	gate := &switchGate{d: policy.Decision{NeedsApproval: true}}
	svc := NewService(rsn, gate,
		fakeConfidence{band: memory.BandMedium}, blast, audit, cache, nil, nil).WithDecisionWebhook(notifier)
	svc.now = func() time.Time { return time.Unix(1000, 0).UTC() }

	_, err := svc.Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.Equal(t, 1, rsn.n)
	before := cache.entries[aFinding.ID]
	audits, notes := len(audit.events), notifier.calls

	// During the outage the conclusion moves too (here the gate's): it is
	// still a change in freshness alone.
	blast.stale, gate.d = true, policy.Decision{}
	d, err := svc.Decide(context.Background(), aFinding)
	require.NoError(t, err)
	assert.Equal(t, 1, rsn.n, "the cached plan is reused: no LLM call for a freshness change")
	assert.False(t, d.BlastRadiusKnown, "the radius is still reported unmeasured")
	assert.Len(t, audit.events, audits, "not recorded")
	assert.Equal(t, notes, notifier.calls, "not notified")
	assert.Equal(t, before, cache.entries[aFinding.ID], "the entry from before the outage stands")

	blast.stale, gate.d = false, policy.Decision{NeedsApproval: true}
	_, err = svc.Decide(context.Background(), aFinding)
	require.NoError(t, err)
	assert.Equal(t, 1, rsn.n, "the recovered walk matches the entry from before the outage")
	assert.Len(t, audit.events, audits)
	assert.Equal(t, notes, notifier.calls)
}

// Without a cached plan a stale walk still reasons, over an unmeasured radius.
func TestDecide_StaleBlastWithoutACachedPlanReasons(t *testing.T) {
	rsn := &countingReasoner{}
	svc := cacheSvc(rsn, newFakeCache(), 0)
	svc.blast = &switchBlast{stale: true}
	d, err := svc.Decide(context.Background(), aFinding)
	require.NoError(t, err)
	assert.Equal(t, 1, rsn.n)
	assert.False(t, d.BlastRadiusKnown)
}
