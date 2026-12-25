package jobs

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/llmusage"
)

type fakeStale struct {
	ids   []string
	limit int
}

func (f *fakeStale) ListStale(_ context.Context, limit int) ([]string, error) {
	f.limit = limit
	return f.ids, nil
}

type fakeBudget struct{ err error }

func (f fakeBudget) Admits(context.Context, llmusage.Purpose) error { return f.err }

type suppressedIDs map[string]bool

func (s suppressedIDs) IsSuppressed(_ context.Context, id string) (bool, error) { return s[id], nil }

// fakeDecideQueue records the decisions a sweep queues; depth is the respond
// queue's current depth.
type fakeDecideQueue struct {
	depth  int
	queued []string
}

func (q *fakeDecideQueue) JobList(context.Context, *river.JobListParams) (*river.JobListResult, error) {
	return &river.JobListResult{Jobs: make([]*rivertype.JobRow, q.depth)}, nil
}

func (q *fakeDecideQueue) Insert(_ context.Context, args river.JobArgs, _ *river.InsertOpts) (*rivertype.JobInsertResult, error) {
	q.queued = append(q.queued, args.(DecideArgs).Finding.ID)
	return &rivertype.JobInsertResult{}, nil
}

func staleSweep(stale *fakeStale, findings *fakeFetcher, suppressed suppressedIDs, budget LLMBudget, reasoning bool, q *fakeDecideQueue) *StaleReasonSweepWorker {
	return &StaleReasonSweepWorker{
		stale: stale, budget: budget, reasoning: reasoning,
		decide: &RespondWorker{findings: findings, suppress: suppressed},
		queue:  func(context.Context) (decideQueue, error) { return q, nil },
	}
}

// A plan decided under an older reasoning logic version that nobody reads is
// never re-decided by enrichment. The hourly sweep queues a fresh decision for
// the oldest stale plans, only for findings the decide worker would accept,
// and never with no LLM, no budget headroom or a full respond queue.
func TestStaleReasonSweep_QueuesOnlyDecidableStalePlans(t *testing.T) {
	findings := newFakeFetcher(
		finding.Finding{ID: "old", Score: 80},
		finding.Finding{ID: "resolved", Score: 80, ResolvedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		finding.Finding{ID: "low", Score: 10},
		finding.Finding{ID: "alert", Score: 80, Source: finding.AlertOnlySource},
		finding.Finding{ID: "silenced", Score: 80},
		finding.Finding{ID: "newer", Score: 70},
	)
	stale := &fakeStale{ids: []string{"old", "resolved", "low", "alert", "silenced", "gone", "newer"}}
	q := &fakeDecideQueue{}
	require.NoError(t, staleSweep(stale, findings, suppressedIDs{"silenced": true}, fakeBudget{}, true, q).Work(context.Background(), nil))
	require.Equal(t, []string{"old", "newer"}, q.queued, "oldest first, only what the decide worker accepts")
	require.Equal(t, staleReasonScan, stale.limit)

	for name, w := range map[string]*StaleReasonSweepWorker{
		"no LLM":             staleSweep(stale, findings, nil, fakeBudget{}, false, &fakeDecideQueue{}),
		"budget spent":       staleSweep(stale, findings, nil, fakeBudget{err: llmusage.ErrBudgetExceeded}, true, &fakeDecideQueue{}),
		"respond queue full": staleSweep(stale, findings, nil, fakeBudget{}, true, &fakeDecideQueue{depth: respondQueueMax}),
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, w.Work(context.Background(), nil))
			q, _ := w.queue(context.Background())
			require.Empty(t, q.(*fakeDecideQueue).queued)
		})
	}
}

// One run queues at most staleReasonMaxPerRun decisions, and never past the
// respond queue's ceiling.
func TestStaleReasonSweep_IsBounded(t *testing.T) {
	var all []finding.Finding
	var ids []string
	for i := range staleReasonMaxPerRun + 50 {
		id := fmt.Sprintf("f%03d", i)
		ids = append(ids, id)
		all = append(all, finding.Finding{ID: id, Score: 80})
	}
	q := &fakeDecideQueue{}
	require.NoError(t, staleSweep(&fakeStale{ids: ids}, newFakeFetcher(all...), suppressedIDs{}, nil, true, q).Work(context.Background(), nil))
	require.Len(t, q.queued, staleReasonMaxPerRun)

	q = &fakeDecideQueue{depth: respondQueueMax - 7}
	require.NoError(t, staleSweep(&fakeStale{ids: ids}, newFakeFetcher(all...), suppressedIDs{}, nil, true, q).Work(context.Background(), nil))
	require.Len(t, q.queued, 7, "the respond queue's ceiling bounds the run")
}

func TestStaleReasonSweep_RoutesToTheRespondLaneAsASingleton(t *testing.T) {
	opts := StaleReasonSweepArgs{}.InsertOpts()
	require.Equal(t, queueRespond, opts.Queue)
	require.NotEmpty(t, opts.UniqueOpts.ByState, "unique while queued or running")
}
