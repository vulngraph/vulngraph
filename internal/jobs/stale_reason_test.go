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
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

type fakeStale struct {
	plans []reasoncache.StalePlan
	limit int
}

func (f *fakeStale) ListStale(_ context.Context, limit int) ([]reasoncache.StalePlan, error) {
	f.limit = limit
	return f.plans, nil
}

// staleOf lists stale plans no governor is waiting on.
func staleOf(ids ...string) *fakeStale {
	f := &fakeStale{}
	for _, id := range ids {
		f.plans = append(f.plans, reasoncache.StalePlan{FindingID: id})
	}
	return f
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
	args   []DecideArgs
}

func (q *fakeDecideQueue) JobList(context.Context, *river.JobListParams) (*river.JobListResult, error) {
	return &river.JobListResult{Jobs: make([]*rivertype.JobRow, q.depth)}, nil
}

func (q *fakeDecideQueue) Insert(_ context.Context, args river.JobArgs, _ *river.InsertOpts) (*rivertype.JobInsertResult, error) {
	q.queued = append(q.queued, args.(DecideArgs).Finding.ID)
	q.args = append(q.args, args.(DecideArgs))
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
	stale := staleOf("old", "resolved", "low", "alert", "silenced", "gone", "newer")
	q := &fakeDecideQueue{}
	require.NoError(t, staleSweep(stale, findings, suppressedIDs{"silenced": true}, fakeBudget{}, true, q).Work(context.Background(), nil))
	require.Equal(t, []string{"old", "newer"}, q.queued, "oldest first, only what the decide worker accepts")
	require.Equal(t, staleReasonScan, stale.limit)

	for name, w := range map[string]*StaleReasonSweepWorker{
		"no LLM":                  staleSweep(stale, findings, nil, fakeBudget{}, false, &fakeDecideQueue{}),
		"budget spent":            staleSweep(stale, findings, nil, fakeBudget{err: llmusage.ErrBudgetExceeded}, true, &fakeDecideQueue{}),
		"respond queue half full": staleSweep(stale, findings, nil, fakeBudget{}, true, &fakeDecideQueue{depth: staleReasonQueueShare}),
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, w.Work(context.Background(), nil))
			q, _ := w.queue(context.Background())
			require.Empty(t, q.(*fakeDecideQueue).queued)
		})
	}
}

// countingBackfill counts the queue-priority backfills run.
type countingBackfill struct{ runs int }

func (c *countingBackfill) BackfillQueuePriorities(context.Context) (int, error) {
	c.runs++
	return 3, nil
}

// Every sweep stamps the queue priority of decisions recorded without one
// (one a supersede carried after the worker started), LLM or not, so they
// do not read first in the review queue until the next start.
func TestStaleReasonSweep_BackfillsQueuePriorities(t *testing.T) {
	for name, reasoning := range map[string]bool{"with an LLM": true, "no LLM": false} {
		t.Run(name, func(t *testing.T) {
			b := &countingBackfill{}
			w := staleSweep(&fakeStale{}, newFakeFetcher(), nil, fakeBudget{}, reasoning, &fakeDecideQueue{})
			w.priorities = b
			require.NoError(t, w.Work(context.Background(), nil))
			require.Equal(t, 1, b.runs)
		})
	}
}

// One run queues at most staleReasonMaxPerRun decisions no governor waits
// on, and never past the respond queue's ceiling.
func TestStaleReasonSweep_IsBounded(t *testing.T) {
	var all []finding.Finding
	var ids []string
	for i := range staleReasonMaxPerRun + 50 {
		id := fmt.Sprintf("f%03d", i)
		ids = append(ids, id)
		all = append(all, finding.Finding{ID: id, Score: 80})
	}
	q := &fakeDecideQueue{}
	require.NoError(t, staleSweep(staleOf(ids...), newFakeFetcher(all...), suppressedIDs{}, nil, true, q).Work(context.Background(), nil))
	require.Len(t, q.queued, staleReasonMaxPerRun)

	q = &fakeDecideQueue{depth: staleReasonQueueShare - 7}
	require.NoError(t, staleSweep(staleOf(ids...), newFakeFetcher(all...), suppressedIDs{}, nil, true, q).Work(context.Background(), nil))
	require.Len(t, q.queued, 7, "the respond queue's ceiling bounds the run")
}

// After a LogicVersion bump every queue card is stale and cannot be approved
// until it is decided again. The sweep decides the cards first: all of them
// the respond queue has room for, past the per-run cap the other stale plans
// keep, then the others. Run again once those decisions landed (their plans
// are no longer stale), it queues the rest, and nothing twice.
func TestStaleReasonSweep_DecidesQueueCardsFirst(t *testing.T) {
	stale := &fakeStale{}
	var all []finding.Finding
	pendingN := staleReasonMaxPerRun * 3
	for i := range pendingN {
		id := fmt.Sprintf("card-%03d", i)
		stale.plans = append(stale.plans, reasoncache.StalePlan{FindingID: id, Pending: true})
		all = append(all, finding.Finding{ID: id, Score: 80})
	}
	for i := range 10 {
		id := fmt.Sprintf("other-%02d", i)
		stale.plans = append(stale.plans, reasoncache.StalePlan{FindingID: id})
		all = append(all, finding.Finding{ID: id, Score: 80})
	}
	q := &fakeDecideQueue{}
	require.NoError(t, staleSweep(stale, newFakeFetcher(all...), suppressedIDs{}, nil, true, q).Work(context.Background(), nil))
	require.Len(t, q.queued, pendingN+10, "every card, past the per-run cap, then the others")
	require.Equal(t, "card-000", q.queued[0])

	q = &fakeDecideQueue{depth: staleReasonQueueShare - 20}
	require.NoError(t, staleSweep(stale, newFakeFetcher(all...), suppressedIDs{}, nil, true, q).Work(context.Background(), nil))
	require.Len(t, q.queued, 20, "bounded by the respond queue's room")
	for _, id := range q.queued {
		require.Contains(t, id, "card-", "cards first")
	}

	// The next run sees only the plans still stale.
	stale.plans = stale.plans[20:]
	q2 := &fakeDecideQueue{}
	require.NoError(t, staleSweep(stale, newFakeFetcher(all...), suppressedIDs{}, nil, true, q2).Work(context.Background(), nil))
	require.NotContains(t, q2.queued, q.queued[0], "a decided card is not queued twice")
}

// However many queue cards a bump left stale, the sweep never fills the
// respond queue: it takes at most a per-run cap and half the queue, so a
// live decide queued by enrichment (respondQueueGuard) still fits after it,
// run after run.
func TestStaleReasonSweep_LeavesRoomForLiveDecides(t *testing.T) {
	stale := &fakeStale{}
	var all []finding.Finding
	for i := range respondQueueMax * 2 {
		id := fmt.Sprintf("card-%04d", i)
		stale.plans = append(stale.plans, reasoncache.StalePlan{FindingID: id, Pending: true})
		all = append(all, finding.Finding{ID: id, Score: 80})
	}
	q := &fakeDecideQueue{}
	require.NoError(t, staleSweep(stale, newFakeFetcher(all...), suppressedIDs{}, nil, true, q).Work(context.Background(), nil))
	require.Len(t, q.queued, staleReasonPendingMaxPerRun, "one run's cap")
	for range 3 { // runs before the respond lane drains anything
		q.depth = len(q.queued)
		require.NoError(t, staleSweep(stale, newFakeFetcher(all...), suppressedIDs{}, nil, true, q).Work(context.Background(), nil))
	}
	q.depth = len(q.queued)
	require.Equal(t, staleReasonQueueShare, q.depth, "never past half the queue")
	require.False(t, respondQueueGuard(context.Background(), finding.Finding{ID: "live"}, q.depth, nil),
		"a live decide still fits")
}

// A threat detection its detector resolved stays in the review queue until a
// verdict (govern.stillAsks). Its stale card is decided again, so it gets text
// and can be approved; a resolved threat nobody waits on, and any other
// resolved finding, is not.
func TestStaleReasonSweep_DecidesAResolvedThreatCard(t *testing.T) {
	resolved := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	findings := newFakeFetcher(
		finding.Finding{ID: "gd-card", Type: "threat", Score: 85, ResolvedAt: resolved},
		finding.Finding{ID: "gd-observed", Type: "threat", Score: 85, ResolvedAt: resolved},
		finding.Finding{ID: "cve-card", Type: "vulnerable_dependency", Score: 85, ResolvedAt: resolved},
	)
	stale := &fakeStale{plans: []reasoncache.StalePlan{
		{FindingID: "gd-card", Pending: true}, {FindingID: "cve-card", Pending: true}, {FindingID: "gd-observed"},
	}}
	q := &fakeDecideQueue{}
	require.NoError(t, staleSweep(stale, findings, suppressedIDs{}, nil, true, q).Work(context.Background(), nil))
	require.Equal(t, []string{"gd-card"}, q.queued)
	require.True(t, q.args[0].PendingThreat)

	// The decide worker decides it on that flag, and only on it.
	w := &RespondWorker{findings: findings, suppress: suppressedIDs{}}
	_, skip, err := w.current(context.Background(), "gd-card", true)
	require.NoError(t, err)
	require.Empty(t, skip)
	_, skip, err = w.current(context.Background(), "gd-card", false)
	require.NoError(t, err)
	require.Equal(t, "resolved", skip)
	_, skip, err = w.current(context.Background(), "cve-card", true)
	require.NoError(t, err)
	require.Equal(t, "resolved", skip)
}

func TestStaleReasonSweep_RoutesToTheRespondLaneAsASingleton(t *testing.T) {
	opts := StaleReasonSweepArgs{}.InsertOpts()
	require.Equal(t, queueRespond, opts.Queue)
	require.NotEmpty(t, opts.UniqueOpts.ByState, "unique while queued or running")
}
