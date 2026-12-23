package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/reason"
)

type fakeDecider struct {
	decision respond.Decision
	err      error
	got      finding.Finding
}

func (f *fakeDecider) Decide(_ context.Context, fnd finding.Finding) (respond.Decision, error) {
	f.got = fnd
	return f.decision, f.err
}

func TestRespondWorker_Decides(t *testing.T) {
	d := &fakeDecider{decision: respond.Decision{FindingID: "f1", Outcome: respond.OutcomeParked}}
	w := &RespondWorker{respond: d}

	err := w.Work(context.Background(), &river.Job[DecideArgs]{Args: DecideArgs{Finding: finding.Finding{ID: "f1"}}})
	require.NoError(t, err)
	require.Equal(t, "f1", d.got.ID, "the job's finding is passed to Decide")
}

func TestRespondWorker_DecideError(t *testing.T) {
	w := &RespondWorker{respond: &fakeDecider{err: errors.New("llm down")}}
	err := w.Work(context.Background(), &river.Job[DecideArgs]{Args: DecideArgs{Finding: finding.Finding{ID: "f1"}}})
	require.ErrorContains(t, err, "Work")
	var cancel *river.JobCancelError
	require.False(t, errors.As(err, &cancel), "a real failure is returned normally so River retries it")
}

func TestRespondWorker_NoLLMConfiguredCancelsInsteadOfRetrying(t *testing.T) {
	wrapped := fmt.Errorf("Decide: reason: %w", reason.ErrNotConfigured)
	w := &RespondWorker{respond: &fakeDecider{err: wrapped}}
	err := w.Work(context.Background(), &river.Job[DecideArgs]{Args: DecideArgs{Finding: finding.Finding{ID: "f1"}}})
	var cancel *river.JobCancelError
	require.True(t, errors.As(err, &cancel), "an unconfigured LLM cancels the job; retrying cannot help")
	require.ErrorIs(t, err, reason.ErrNotConfigured)
}

// A model that returns an unusable plan twice must not burn River's retry
// budget (two LLM calls per attempt) on the same prompt: the job is cancelled,
// no decision is recorded, and the next enrichment decides the finding again.
func TestRespondWorker_UnusablePlanCancelsInsteadOfRetrying(t *testing.T) {
	wrapped := fmt.Errorf("Decide: reason: %w", fmt.Errorf("%w: %w", reason.ErrUnusablePlan, errors.New("placeholder summary")))
	decider := &fakeDecider{err: wrapped}
	w := &RespondWorker{respond: decider}
	err := w.Work(context.Background(), &river.Job[DecideArgs]{Args: DecideArgs{Finding: finding.Finding{ID: "f1"}}})
	var cancel *river.JobCancelError
	require.True(t, errors.As(err, &cancel), "an unusable plan cancels the job; the same prompt will not improve")
	require.ErrorIs(t, err, reason.ErrUnusablePlan)
	require.Equal(t, "f1", decider.got.ID)
}
