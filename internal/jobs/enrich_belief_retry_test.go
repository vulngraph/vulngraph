package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

type retryFindingWriter struct{}

func (retryFindingWriter) RecordEnrichment(context.Context, []finding.Enrichment) error { return nil }
func (retryFindingWriter) ByIDs(context.Context, []string) ([]finding.Finding, error) {
	return nil, nil
}

type retrySignals struct{}

func (retrySignals) WriteFactors(context.Context, string, string, enrich.Score) error { return nil }
func (retrySignals) Factors(context.Context, string) ([]enrich.Factor, error)         { return nil, nil }
func (retrySignals) FactorsAsOf(context.Context, string) ([]enrich.Factor, time.Time, error) {
	return nil, time.Time{}, nil
}
func (retrySignals) WriteFactorBatch(context.Context, []enrich.FactorWrite) error { return nil }

// flakyBeliefs fails every write while err is set and records the findings of
// each write that succeeded.
type flakyBeliefs struct {
	err    error
	formed [][]string
}

func (b *flakyBeliefs) FormBeliefs(_ context.Context, ins []enrich.BeliefInput) error {
	if b.err != nil {
		return b.err
	}
	ids := make([]string, len(ins))
	for i, in := range ins {
		ids[i] = in.FindingID
	}
	b.formed = append(b.formed, ids)
	return nil
}

// A belief write that fails is re-formed by the next enrichment of the same
// finding, even though that finding is by then unchanged and freshly scored:
// the failure fails the batch, so its cache entry is never completed and the
// change-gate does not skip it. Logged and dropped, the belief was lost for
// good, because nothing else re-forms the belief of an unchanged finding.
func TestBatchWorkerReformsBeliefAfterFailedWrite(t *testing.T) {
	f := finding.Finding{ID: "f1", Source: "one", Severity: finding.SeverityHigh, Score: 30, ResourceID: "r1"}
	reader := &batchWorkReader{fakeFetcher: newFakeFetcher(f)}
	cache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
	beliefs := &flakyBeliefs{err: errors.New("Form: persist: Upsert: Batch: context deadline exceeded")}
	svc := enrich.NewService(retryFindingWriter{}, retrySignals{}, []enrich.Source{enrich.BaseSeverity{}},
		enrich.WithBeliefFormer(beliefs))
	w := &EnrichWorker{findings: reader, enrich: svc, cache: cache, notify: &alertRecorder{},
		maxAge: time.Hour, now: func() time.Time { return gateNow }}
	p := &batchEnrichmentProcessor{worker: w, findings: reader}
	inputs := []enrichwork.Input{{ID: f.ID, Source: f.Source}}

	err := p.ProcessEnrichment(t.Context(), inputs)
	require.ErrorIs(t, err, beliefs.err, "a lost belief write must fail the work so it is retried")
	require.Empty(t, beliefs.formed)

	beliefs.err = nil
	require.NoError(t, p.ProcessEnrichment(t.Context(), inputs))
	require.Equal(t, [][]string{{f.ID}}, beliefs.formed,
		"the unchanged, freshly scored finding is re-enriched and its belief formed")

	require.NoError(t, p.ProcessEnrichment(t.Context(), inputs))
	require.Len(t, beliefs.formed, 1, "once formed, the unchanged fresh finding is skipped again")
}
