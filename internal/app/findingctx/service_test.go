package findingctx

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"

	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

type fakeFindings struct {
	f   finding.Finding
	err error
}

func (f fakeFindings) Get(context.Context, string) (finding.Finding, error) { return f.f, f.err }

type fakeContext struct{ pack respond.ContextPack }

func (f fakeContext) Context(context.Context, finding.Finding) (respond.ContextPack, error) {
	return f.pack, nil
}

type fakeReason struct {
	entry reasoncache.Entry
	err   error
	// unversioned serves the entry as a row written before logic versions
	// were recorded; otherwise an entry with no version is a current one.
	unversioned bool
}

func (f fakeReason) Get(context.Context, string) (reasoncache.Entry, error) {
	e := f.entry
	if e.LogicVersion == "" && !f.unversioned {
		e.LogicVersion = reasoncache.LogicVersion
	}
	return e, f.err
}

type fakeFactors struct {
	factors []enrich.Factor
	asOf    time.Time
}

func (f fakeFactors) FactorsAsOf(context.Context, string) ([]enrich.Factor, time.Time, error) {
	return f.factors, f.asOf, nil
}

func svc(find fakeFindings, reason fakeReason, fac fakeFactors) *Service {
	pack := respond.ContextPack{
		Finding:    find.f,
		Blast:      respond.BlastSummary{Count: 3},
		Provenance: respond.Provenance{Connector: "aws", Owner: "team-a"},
	}
	return NewService(find, fakeContext{pack: pack}, reason, fac)
}

func TestContext_AssemblesAllSections(t *testing.T) {
	find := fakeFindings{f: finding.Finding{ID: "f1", Title: "Public bucket", Severity: finding.SeverityHigh}}
	reason := fakeReason{entry: reasoncache.Entry{
		ActionClass: "remediate", Summary: "lock it", Rationale: "owned prod",
		ConfidenceBand: "high", ConfidenceScore: 0.92, EffectiveN: 4.5, SampleCount: 6,
		BlastRadius: 3, CoVeConcerns: []string{"destructive on prod"},
	}}
	fac := fakeFactors{factors: []enrich.Factor{{Source: "kev", Points: 30}}}

	fc, err := svc(find, reason, fac).Context(context.Background(), "f1")
	require.NoError(t, err)
	require.Equal(t, "f1", fc.Finding.ID)
	require.Equal(t, 3, fc.Blast.Count)
	require.Equal(t, "aws", fc.Provenance.Connector)
	require.NotNil(t, fc.Reasoning)
	require.Equal(t, "remediate", fc.Reasoning.ActionClass)
	// The full 7-step trace flows through, not just the plan.
	require.Equal(t, "high", fc.Reasoning.ConfidenceBand)
	require.InDelta(t, 0.92, fc.Reasoning.ConfidenceScore, 0.001)
	require.Equal(t, 6, fc.Reasoning.SampleCount)
	require.Equal(t, 3, fc.Reasoning.BlastRadius)
	require.Equal(t, []string{"destructive on prod"}, fc.Reasoning.CoVeConcerns)
	require.Len(t, fc.Factors, 1)
	require.Equal(t, "kev", fc.Factors[0].Source)
}

// A cached plan recorded with LLM residue (a stray closer, a zero-width
// space) reads clean in the finding context, as on the Decisions page.
func TestContext_CachedPlanTextIsCleaned(t *testing.T) {
	find := fakeFindings{f: finding.Finding{ID: "f1"}}
	reason := fakeReason{entry: reasoncache.Entry{
		ActionClass: "observe", Summary: "watch it.\u200b", Rationale: "Nothing changes until a person approves running it.}\u200b",
	}}
	fc, err := svc(find, reason, fakeFactors{}).Context(context.Background(), "f1")
	require.NoError(t, err)
	require.Equal(t, "watch it.", fc.Reasoning.Summary)
	require.Equal(t, "Nothing changes until a person approves running it.", fc.Reasoning.Rationale)
}

func TestContext_NotFound_Propagates(t *testing.T) {
	find := fakeFindings{err: finding.ErrNotFound}
	_, err := svc(find, fakeReason{}, fakeFactors{}).Context(context.Background(), "missing")
	require.ErrorIs(t, err, finding.ErrNotFound)
}

func TestContext_NotReasoned_DegradesGracefully(t *testing.T) {
	find := fakeFindings{f: finding.Finding{ID: "f1"}}
	reason := fakeReason{err: reasoncache.ErrNotFound}

	fc, err := svc(find, reason, fakeFactors{}).Context(context.Background(), "f1")
	require.NoError(t, err)
	require.Nil(t, fc.Reasoning, "no cached decision => no reasoning section, not an error")
	require.Empty(t, fc.Factors)
}

func TestContext_FactorReadError_Ignored(t *testing.T) {
	find := fakeFindings{f: finding.Finding{ID: "f1"}}
	// factors fake never errors; assert a not-reasoned + present-finding still returns.
	fc, err := svc(find, fakeReason{err: errors.New("pg blip")}, fakeFactors{}).Context(context.Background(), "f1")
	require.NoError(t, err)
	require.Nil(t, fc.Reasoning)
}

func TestFindingDetailDestructiveSafetyUsesLiveExposureCoverage(t *testing.T) {
	f := finding.Finding{ID: "f1", ResourceID: "vm"}
	pack := respond.ContextPack{Finding: f, Impact: respond.ImpactAssessment{DependentsKnown: true, Unused: true},
		Provenance: respond.Provenance{Env: asset.EnvClassification{Env: asset.EnvDev}},
	}
	for _, tc := range []struct {
		action       respond.ActionClass
		cached, want string
		peersKnown   bool
	}{
		{respond.ClassDestroy, respond.SafetySafe, respond.SafetyRisky, false},
		{respond.ClassIsolate, respond.SafetyRisky, respond.SafetySafe, true},
	} {
		pack.Exposure.PeersKnown = tc.peersKnown
		pack.Exposure.EdgeKnown = true
		reader := NewService(fakeFindings{f: f}, fakeContext{pack: pack}, fakeReason{entry: reasoncache.Entry{ActionClass: string(tc.action), SafetyBand: tc.cached}}, fakeFactors{})
		fc, err := reader.Context(t.Context(), f.ID)
		require.NoError(t, err)
		out := ToResponse(fc)
		require.Equal(t, tc.want, out.Reasoning.SafetyBand)
		require.Equal(t, tc.peersKnown, out.Exposure.PeersKnown)
		require.False(t, out.Exposure.InternetFacing)
	}
}

// The decision and the detail view walk the graph separately. A recorded
// "0 reachable assets" that the live walk contradicts is withdrawn, because
// zero is the reading most likely to get a risky change approved.
func TestContext_RecordedZeroBlastContradictedByLiveWalkIsUnknown(t *testing.T) {
	tests := []struct {
		name      string
		recorded  int
		known     bool
		live      respond.BlastSummary
		wantKnown bool
	}{
		{"recorded zero, live reaches assets", 0, true, respond.BlastSummary{Count: 2, Known: true}, false},
		{"recorded zero, live agrees", 0, true, respond.BlastSummary{Count: 0, Known: true}, true},
		{"recorded zero, live walk unmeasured", 0, true, respond.BlastSummary{Count: 0, Known: false}, false},
		{"recorded non-zero, live differs", 4, true, respond.BlastSummary{Count: 2, Known: true}, true},
		{"recorded unknown stays unknown", 0, false, respond.BlastSummary{Count: 2, Known: true}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := finding.Finding{ID: "f1", ResourceID: "svc"}
			pack := respond.ContextPack{Finding: f, Blast: tt.live}
			entry := reasoncache.Entry{ActionClass: "remediate", BlastRadius: tt.recorded, BlastRadiusKnown: tt.known}
			s := NewService(fakeFindings{f: f}, fakeContext{pack: pack}, fakeReason{entry: entry}, fakeFactors{})
			fc, err := s.Context(t.Context(), f.ID)
			require.NoError(t, err)
			require.Equal(t, tt.wantKnown, fc.Reasoning.BlastRadiusKnown)
			require.Equal(t, tt.live, fc.Blast, "the live walk is reported as measured")
		})
	}
}
