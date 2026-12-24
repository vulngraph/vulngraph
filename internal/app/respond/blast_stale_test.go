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

// switchBlast is a measured walk until why is set, then the walk no current
// correlation sweep stands behind, for that reason.
type switchBlast struct {
	fakeBlast
	why string
}

func (b *switchBlast) BlastRadius(ctx context.Context, id string, depth int) (asset.BlastRadius, error) {
	if b.why != "" {
		return asset.BlastRadius{SeedID: id, Assets: []asset.Asset{{ID: id}}}, &asset.BlastStaleError{Why: b.why}
	}
	return b.fakeBlast.BlastRadius(ctx, id, depth)
}

// switchLineage assesses exposure over out, unknown for why without an edge.
type switchLineage struct {
	fakeLineage
	out []asset.Edge
	why asset.ExposureUnknown
}

func (l *switchLineage) ExposureAssessByID(context.Context, string) (string, asset.ExposureUnknown, error) {
	return fakeAssess(l.out, l.why)
}

// outage starts a correlation outage: the blast walk and the exposure sweep
// both go stale.
func (r *outageRig) outage() {
	r.blast.why, r.lineage.why = asset.StaleNoSweep, asset.ExposureUnknownNoSweep
}

// outageRig is a decision service over a cache, a counting reasoner, a gate
// and a blast walk the test switches, with its audit, notifier and repeat
// counter.
type outageRig struct {
	svc      *Service
	cache    *fakeCache
	rsn      *countingReasoner
	blast    *switchBlast
	gate     *switchGate
	audit    *fakeAudit
	notifier *fakeNotifier
	repeats  *fakeRepeatTracker
	lineage  *switchLineage
}

func newOutageRig() *outageRig {
	r := &outageRig{cache: newFakeCache(), rsn: &countingReasoner{}, blast: &switchBlast{fakeBlast: fakeBlast{n: 2}},
		gate: &switchGate{d: policy.Decision{NeedsApproval: true}}, audit: &fakeAudit{}, notifier: &fakeNotifier{},
		repeats: newFakeRepeatTracker(), lineage: &switchLineage{}}
	r.svc = NewService(r.rsn, r.gate, fakeConfidence{band: memory.BandMedium}, r.blast, r.audit, r.cache, nil, r.lineage).
		WithDecisionWebhook(r.notifier).WithRepeatTracker(r.repeats)
	r.svc.now = func() time.Time { return time.Unix(1000, 0).UTC() }
	return r
}

func (r *outageRig) decide(t *testing.T, f finding.Finding) Decision {
	t.Helper()
	d, err := r.svc.Decide(context.Background(), f)
	require.NoError(t, err)
	return d
}

// A correlate outage changes a decision's blast membership (the walk returns
// the seed alone) though nothing about the finding changed. It must not spend
// an LLM call, nor record, notify, count or cache a conclusion that moved for
// freshness alone; when the sweep recovers, the entry from before the outage
// is a cache hit again.
func TestDecide_StaleBlastIsAFreshnessChangeOnly(t *testing.T) {
	r := newOutageRig()
	r.decide(t, aFinding)
	require.Equal(t, 1, r.rsn.n)
	before := r.cache.entries[aFinding.ID]
	require.NotEmpty(t, before.ContextFingerprint)
	audits, notes := len(r.audit.events), r.notifier.calls

	// During the outage the conclusion moves too (here the gate's): it is
	// still a change in freshness alone.
	r.blast.why, r.gate.d = asset.StaleNoSweep, policy.Decision{}
	d := r.decide(t, aFinding)
	assert.Equal(t, 1, r.rsn.n, "the cached plan is reused: no LLM call for a freshness change")
	assert.False(t, d.BlastRadiusKnown, "the radius is still reported unmeasured")
	assert.Len(t, r.audit.events, audits, "not recorded")
	assert.Equal(t, notes, r.notifier.calls, "not notified")
	assert.Zero(t, r.repeats.counts[aFinding.ID], "a freshness-only reuse is not a repeat")
	assert.Equal(t, before, r.cache.entries[aFinding.ID], "the entry from before the outage stands")

	r.blast.why, r.gate.d = "", policy.Decision{NeedsApproval: true}
	r.decide(t, aFinding)
	assert.Equal(t, 1, r.rsn.n, "the recovered walk matches the entry from before the outage")
	assert.Len(t, r.audit.events, audits)
	assert.Equal(t, notes, r.notifier.calls)
}

// During an outage, anything about the finding other than its blast walk that
// changed is new context: it is reasoned, recorded and notified as usual.
func TestDecide_OutageStillReasonsAChangedFinding(t *testing.T) {
	for name, change := range map[string]func(finding.Finding) finding.Finding{
		"turns known-exploited": func(f finding.Finding) finding.Finding { f.KnownExploited = true; return f },
		"changes band":          func(f finding.Finding) finding.Finding { f.ScoreBand = "page"; return f },
		"changes check":         func(f finding.Finding) finding.Finding { f.CheckID = "other-check"; return f },
	} {
		t.Run(name, func(t *testing.T) {
			r := newOutageRig()
			r.decide(t, aFinding)
			audits, notes := len(r.audit.events), r.notifier.calls
			r.blast.why = asset.StaleNoSweep
			r.decide(t, change(aFinding))
			assert.Equal(t, 2, r.rsn.n, "reasoned again")
			assert.Len(t, r.audit.events, audits+1, "recorded")
			assert.Equal(t, notes+1, r.notifier.calls, "notified")
		})
	}
}

// A resource the newest sweep has not reached yet is no outage: its first
// measured walk is new context, so a stale walk for it reasons as usual.
func TestDecide_NewAssetStaleWalkIsNoOutage(t *testing.T) {
	r := newOutageRig()
	r.decide(t, aFinding)
	r.blast.why = asset.StaleNewAsset
	r.decide(t, aFinding)
	assert.Equal(t, 2, r.rsn.n)

	// Nor does an entry with no context fingerprint match one.
	old := r.cache.entries[aFinding.ID]
	old.ContextFingerprint, old.Fingerprint = "", "other"
	r.cache.entries[aFinding.ID] = old
	r.decide(t, aFinding)
	assert.Equal(t, 3, r.rsn.n)
}

// An entry written before the context fingerprint existed cannot show that
// only the walk changed, so an outage reasons it again; a measured hit fills
// the context fingerprint in for next time.
func TestDecide_OutageWithAnOldEntryReasons(t *testing.T) {
	r := newOutageRig()
	r.decide(t, aFinding)
	old := r.cache.entries[aFinding.ID]
	old.ContextFingerprint = ""
	r.cache.entries[aFinding.ID] = old

	r.decide(t, aFinding)
	assert.Equal(t, 1, r.rsn.n, "a measured walk still hits")
	assert.NotEmpty(t, r.cache.entries[aFinding.ID].ContextFingerprint, "and fills the context fingerprint in")

	old.ContextFingerprint = ""
	r.cache.entries[aFinding.ID] = old
	r.blast.why = asset.StaleNoSweep
	r.decide(t, aFinding)
	assert.Equal(t, 2, r.rsn.n)
}

// Without a cached plan a stale walk still reasons, over an unmeasured radius.
func TestDecide_StaleBlastWithoutACachedPlanReasons(t *testing.T) {
	r := newOutageRig()
	r.blast.why = asset.StaleNoSweep
	d := r.decide(t, aFinding)
	assert.Equal(t, 1, r.rsn.n)
	assert.False(t, d.BlastRadiusKnown)
}

// An outage also turns an edgeless resource's exposure unknown, for want of a
// fresh exposure sweep alone: with its blast walk, that is still a freshness
// change, so the plan is reused with no LLM call, record, notification or
// repeat.
func TestDecide_OutageExposureUnknownIsAFreshnessChange(t *testing.T) {
	r := newOutageRig()
	r.decide(t, aFinding)
	audits, notes := len(r.audit.events), r.notifier.calls

	r.outage()
	d := r.decide(t, aFinding)
	require.False(t, d.BlastRadiusKnown)
	assert.Equal(t, 1, r.rsn.n, "no LLM call")
	assert.Len(t, r.audit.events, audits, "not recorded")
	assert.Equal(t, notes, r.notifier.calls, "not notified")
	assert.Zero(t, r.repeats.counts[aFinding.ID], "not a repeat")
}

// An exposure tier that changes on evidence during an outage is new context:
// an edge drawn or gone is reasoned, recorded and notified.
func TestDecide_OutageExposureEvidenceStillReasons(t *testing.T) {
	confirmed := asset.Edge{SrcID: "i-1", DstID: "internet", EdgeType: "exposed_to_internet",
		Properties: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}}
	possible := asset.Edge{SrcID: "i-1", DstID: "internet", EdgeType: "exposed_to_internet",
		Properties: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}}
	for name, c := range map[string]struct{ before, during []asset.Edge }{
		"a confirmed edge appears": {nil, []asset.Edge{confirmed}},
		"a possible edge appears":  {nil, []asset.Edge{possible}},
		"a possible edge is gone":  {[]asset.Edge{possible}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			r := newOutageRig()
			r.lineage.out = c.before
			r.decide(t, aFinding)
			audits, notes := len(r.audit.events), r.notifier.calls
			r.outage()
			r.lineage.out = c.during
			r.decide(t, aFinding)
			assert.Equal(t, 2, r.rsn.n, "reasoned again")
			assert.Len(t, r.audit.events, audits+1, "recorded")
			assert.Equal(t, notes+1, r.notifier.calls, "notified")
		})
	}
}

// Outside an outage every other reason the exposure tier is unknown is the
// finding's context: a finding whose exposure turns unknown for it is reasoned,
// recorded and notified; a known asset collected again since the sweep's view
// is not, since it recurs after every collection and the next sweep decides it.
func TestDecide_ExposureUnknownReasonsAreContext(t *testing.T) {
	for why, reasons := range map[asset.ExposureUnknown]bool{
		asset.ExposureUnknownNotEvaluated:   true,
		asset.ExposureUnknownClaimed:        true,
		asset.ExposureUnknownEphemeralGone:  true,
		asset.ExposureUnknownNewAsset:       true,
		asset.ExposureUnknownNotInInventory: true,
		asset.ExposureUnknownReadFailed:     true,
		asset.ExposureUnknownRewritten:      false,
	} {
		t.Run(string(why), func(t *testing.T) {
			r := newOutageRig()
			r.decide(t, aFinding)
			audits := len(r.audit.events)
			r.lineage.why = why
			r.decide(t, aFinding)
			if reasons {
				assert.Equal(t, 2, r.rsn.n, "reasoned again")
				assert.Len(t, r.audit.events, audits+1)
				return
			}
			assert.Equal(t, 1, r.rsn.n, "not reasoned again")
		})
	}
}
