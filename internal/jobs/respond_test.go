package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/reason"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

type fakeDecider struct {
	decision respond.Decision
	err      error
	got      finding.Finding
	calls    int
}

func (f *fakeDecider) Decide(_ context.Context, fnd finding.Finding) (respond.Decision, error) {
	f.calls++
	f.got = fnd
	return f.decision, f.err
}

// erroringFetcher fails every read, as ClickHouse does under contention.
type erroringFetcher struct{ err error }

func (f erroringFetcher) Get(context.Context, string) (finding.Finding, error) {
	return finding.Finding{}, f.err
}

// pipelineFinding is a finding that still qualifies for a decision.
func pipelineFinding(id string) finding.Finding {
	return finding.Finding{ID: id, Score: 72, ScoreBand: string(enrich.BandPipeline)}
}

// respondWorker wires a worker whose re-read returns current and whose
// suppression store reports nothing suppressed.
func respondWorker(d decider, current ...finding.Finding) *RespondWorker {
	return &RespondWorker{respond: d, findings: newFakeFetcher(current...), suppress: &fakeSuppressionChecker{}}
}

func decideJob(snapshot finding.Finding) *river.Job[DecideArgs] {
	return &river.Job[DecideArgs]{Args: DecideArgs{Finding: snapshot}}
}

func requireCancelled(t *testing.T, err error) {
	t.Helper()
	var cancel *river.JobCancelError
	require.True(t, errors.As(err, &cancel), "the job is cancelled, not retried: %v", err)
}

func TestRespondWorker_Decides(t *testing.T) {
	d := &fakeDecider{decision: respond.Decision{FindingID: "f1", Outcome: respond.OutcomeParked}}
	w := respondWorker(d, pipelineFinding("f1"))

	require.NoError(t, w.Work(context.Background(), decideJob(finding.Finding{ID: "f1"})))
	require.Equal(t, "f1", d.got.ID, "the job's finding is passed to Decide")
}

// laggingReplica serves the enriched row only to a consistent read; any other
// read lands on a replica that has not seen the enrichment insert yet.
type laggingReplica struct{ enriched finding.Finding }

func (r laggingReplica) Get(ctx context.Context, id string) (finding.Finding, error) {
	if dbutil.WantsReadOwnWrites(ctx) {
		return r.enriched, nil
	}
	return finding.Finding{ID: id}, nil
}

// Decide is enqueued right after the enrichment insert. A stale replica would
// show the pre-enrichment score of 0 and cancel the decision for good.
func TestRespondWorker_ReRead_SeesTheEnrichmentItWasQueuedFor(t *testing.T) {
	d := &fakeDecider{decision: respond.Decision{FindingID: "f1", Outcome: respond.OutcomeParked}}
	w := respondWorker(d)
	w.findings = laggingReplica{enriched: pipelineFinding("f1")}

	require.NoError(t, w.Work(context.Background(), decideJob(finding.Finding{ID: "f1"})))
	require.Equal(t, 1, d.calls, "decided on the enriched row, not a stale replica's")
}

// The queued snapshot is days old when a backlog drains; a fresher enqueue is
// deduplicated onto it. A finding whose score has since dropped below the
// pipeline threshold, or that was resolved or suppressed, is not decided.
func TestRespondWorker_CancelsWhenFindingNoLongerQualifies(t *testing.T) {
	snapshot := pipelineFinding("f1")
	below := pipelineFinding("f1")
	below.Score, below.ScoreBand = enrich.ThresholdPipeline-1, string(enrich.BandMonitor)
	resolved := pipelineFinding("f1")
	resolved.ResolvedAt = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	unenriched := pipelineFinding("f1")
	unenriched.Score, unenriched.ScoreBand = 0, ""

	tests := []struct {
		name       string
		current    []finding.Finding
		suppressed bool
	}{
		{"score now below the pipeline threshold", []finding.Finding{below}, false},
		{"resolved since it was queued", []finding.Finding{resolved}, false},
		{"suppressed since it was queued", []finding.Finding{snapshot}, true},
		{"no longer enriched", []finding.Finding{unenriched}, false},
		{"no longer exists", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakeDecider{}
			w := respondWorker(d, tt.current...)
			w.suppress = &fakeSuppressionChecker{suppressed: tt.suppressed}

			err := w.Work(context.Background(), decideJob(snapshot))
			requireCancelled(t, err)
			require.Zero(t, d.calls, "never decided on the stale snapshot")
		})
	}
}

// The decision is made over the re-read row, not the snapshot: the score and
// band it records are the current ones.
func TestRespondWorker_DecidesOnTheFreshRow(t *testing.T) {
	snapshot := pipelineFinding("f1")
	fresh := pipelineFinding("f1")
	fresh.Score, fresh.ScoreBand = 91, string(enrich.BandPage)
	d := &fakeDecider{}

	require.NoError(t, respondWorker(d, fresh).Work(context.Background(), decideJob(snapshot)))
	require.Equal(t, uint8(91), d.got.Score)
	require.Equal(t, string(enrich.BandPage), d.got.ScoreBand)
}

// A failed re-read is not a reason to fall back on the snapshot: the job
// errors and River retries it.
func TestRespondWorker_ReadErrorRetries(t *testing.T) {
	tests := []struct {
		name string
		w    func(d decider) *RespondWorker
	}{
		{"finding read fails", func(d decider) *RespondWorker {
			return &RespondWorker{respond: d, findings: erroringFetcher{err: errors.New("clickhouse busy")}, suppress: &fakeSuppressionChecker{}}
		}},
		{"suppression read fails", func(d decider) *RespondWorker {
			w := respondWorker(d, pipelineFinding("f1"))
			w.suppress = &fakeSuppressionChecker{err: errors.New("pg busy")}
			return w
		}},
		{"no reader wired", func(d decider) *RespondWorker { return &RespondWorker{respond: d} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakeDecider{}
			err := tt.w(d).Work(context.Background(), decideJob(pipelineFinding("f1")))
			require.Error(t, err)
			var cancel *river.JobCancelError
			require.False(t, errors.As(err, &cancel), "a failed read is retried, not cancelled")
			require.Zero(t, d.calls, "never decided on the stale snapshot")
		})
	}
}

func TestRespondWorker_DecideError(t *testing.T) {
	w := respondWorker(&fakeDecider{err: errors.New("llm down")}, pipelineFinding("f1"))
	err := w.Work(context.Background(), decideJob(finding.Finding{ID: "f1"}))
	require.ErrorContains(t, err, "Work")
	var cancel *river.JobCancelError
	require.False(t, errors.As(err, &cancel), "a real failure is returned normally so River retries it")
}

func TestRespondWorker_NoLLMConfiguredCancelsInsteadOfRetrying(t *testing.T) {
	wrapped := fmt.Errorf("Decide: reason: %w", reason.ErrNotConfigured)
	w := respondWorker(&fakeDecider{err: wrapped}, pipelineFinding("f1"))
	err := w.Work(context.Background(), decideJob(finding.Finding{ID: "f1"}))
	requireCancelled(t, err)
	require.ErrorIs(t, err, reason.ErrNotConfigured)
}

// A model that returns an unusable plan twice must not burn River's retry
// budget (two LLM calls per attempt) on the same prompt: the job is cancelled,
// no decision is recorded, and the next enrichment decides the finding again.
func TestRespondWorker_UnusablePlanCancelsInsteadOfRetrying(t *testing.T) {
	wrapped := fmt.Errorf("Decide: reason: %w", fmt.Errorf("%w: %w", reason.ErrUnusablePlan, errors.New("placeholder summary")))
	decider := &fakeDecider{err: wrapped}
	w := respondWorker(decider, pipelineFinding("f1"))
	err := w.Work(context.Background(), decideJob(finding.Finding{ID: "f1"}))
	requireCancelled(t, err)
	require.ErrorIs(t, err, reason.ErrUnusablePlan)
	require.Equal(t, "f1", decider.got.ID)
}

// A nil service must not become a typed-nil interface that passes the wired
// check and then panics.
func TestRespondWorker_NilServicesAreUnwired(t *testing.T) {
	w := &RespondWorker{respond: &fakeDecider{}, findings: decideFindings(nil), suppress: decideSuppressions(nil)}
	require.Nil(t, w.findings)
	require.Nil(t, w.suppress)
	require.Error(t, w.Work(context.Background(), decideJob(pipelineFinding("f1"))))
	require.NotNil(t, decideFindings(&finding.Service{}))
}
