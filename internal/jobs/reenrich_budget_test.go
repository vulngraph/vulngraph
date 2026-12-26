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
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

func TestParseReenrichRates(t *testing.T) {
	for _, tc := range []struct {
		floor, ceiling string
		wantF, wantC   int
		bad            bool
	}{
		{"", "", DefaultReenrichPerMinute, DefaultReenrichMaxPerMinute, false},
		{"  ", " ", DefaultReenrichPerMinute, DefaultReenrichMaxPerMinute, false},
		{"1", "", 1, DefaultReenrichMaxPerMinute, false},
		{" 600 ", "800", 600, 800, false},
		{"1200", "", 1200, 1200, false},
		{"1500", "1500", MaxReenrichPerMinute, MaxReenrichPerMinute, false},
		{"300", "300", 300, 300, false},
		{"0", "", 0, 0, true},
		{"-1", "", 0, 0, true},
		{"1501", "", 0, 0, true},
		{"2.5", "", 0, 0, true},
		{"fast", "", 0, 0, true},
		{"", "0", 0, 0, true},
		{"", "1501", 0, 0, true},
		{"400", "300", 0, 0, true},
	} {
		f, c, err := ParseReenrichRates(tc.floor, tc.ceiling)
		if tc.bad {
			require.ErrorIs(t, err, ErrInvalidReenrichRate, "%q/%q", tc.floor, tc.ceiling)
			continue
		}
		require.NoError(t, err, "%q/%q", tc.floor, tc.ceiling)
		require.Equal(t, tc.wantF, f)
		require.Equal(t, tc.wantC, c)
	}
}

// The budget is enforced where the pass admits: one round reads and admits at
// most the chosen rate times the round delay, and rounds are a round delay
// apart. At the largest rate a round's own admission stays below the backlog
// ceiling its backpressure check measures.
func TestReenrichWorker_BudgetBoundsEveryRound(t *testing.T) {
	require.Equal(t, reenrichChunk, reenrichChunkFor(0), "a worker built without a rate runs the default floor")
	require.Equal(t, 1_150, reenrichChunk, "the floor keeps the pacing the pass had before it was configurable")
	require.Less(t, reenrichChunkFor(MaxReenrichPerMinute), reenrichQueueCeiling,
		"one round at the largest budget must not fill the backlog it is gated on")

	const floor, ceiling = 40, 100
	corpus := make([]string, 2_000)
	for i := range corpus {
		corpus[i] = fmt.Sprintf("f-%04d", i)
	}
	pager := &limitPager{ids: corpus}
	pending := &fakePending{freshBacklog: enrichwork.Backlog{Rows: reenrichIdleFreshRows}}
	w := batchWorker(pager, pending)
	w.perMinute, w.maxPerMinute = floor, ceiling
	args := corpusRound("")
	for range 2 {
		next, err := w.round(batchCtx(t), args)
		require.NoError(t, err)
		args = *next
	}
	pending.freshBacklog = enrichwork.Backlog{}
	next, err := w.round(batchCtx(t), args)
	require.NoError(t, err)
	require.NotNil(t, next)

	per := int(reenrichRoundDelay / time.Minute)
	require.Equal(t, []int{floor * per, floor * per, ceiling * per}, pager.limits,
		"the floor while change work waits, the ceiling once it is idle")
	require.Len(t, pending.ids, (2*floor+ceiling)*per, "rounds admit their budgets, never the corpus")
	require.Equal(t, corpus[:(2*floor+ceiling)*per], pending.ids, "rounds walk on from where the last one stopped")
	require.Equal(t, 3*(reenrichCorpusHigh/(floor*per)+1), reenrichMaxRoundsFor(floor*per),
		"a smaller budget needs more rounds, so the runaway backstop scales with it")
}

// Change-driven work decides the rate: a backlog of fresh changes, or an old
// one, drops the pass to its floor, and an unread or unmeasured backlog is
// never read as idle.
func TestReenrichWorker_RateYieldsToChangeDrivenWork(t *testing.T) {
	w := &ReenrichWorker{perMinute: 230, maxPerMinute: 1000}
	for _, tc := range []struct {
		name  string
		queue reenrichQueue
		want  int
		why   string
	}{
		{"idle", pendingReenrichQueue{pending: &fakePending{}}, 1000, "idle"},
		{"few but young", pendingReenrichQueue{pending: &fakePending{freshBacklog: enrichwork.Backlog{Rows: 999, OldestAge: 59 * time.Second}}}, 1000, "idle"},
		{"many", pendingReenrichQueue{pending: &fakePending{freshBacklog: enrichwork.Backlog{Rows: reenrichIdleFreshRows}}}, 230, "change_work_waiting"},
		{"old", pendingReenrichQueue{pending: &fakePending{freshBacklog: enrichwork.Backlog{Rows: 1, OldestAge: reenrichIdleFreshAge}}}, 230, "change_work_waiting"},
		{"unread", pendingReenrichQueue{pending: &fakePending{freshErr: errors.New("pg down")}}, 230, "unread"},
		{"river mode", riverReenrichQueue{}, 230, "unmeasured"},
		{"no queue", nil, 230, "unmeasured"},
	} {
		got, why := w.rate(t.Context(), tc.queue)
		require.Equal(t, tc.want, got, tc.name)
		require.Equal(t, tc.why, why, tc.name)
	}
	require.Equal(t, DefaultReenrichMaxPerMinute, (&ReenrichWorker{}).ceiling())
	require.Equal(t, 1200, (&ReenrichWorker{perMinute: 1200}).ceiling(), "the ceiling is never below the floor")
}

// A big stale set never delays change-driven work: the pass admits at a
// routine priority (below fresh changes, which River and each pending shard
// serve first), cannot fill the shard capacity reserved for fresh changes,
// and its corpus walk skips a round outright while the backlog is deep. The
// drift sweep, which runs at a priority above the pass, leaves a logic-only
// miss to it (TestSweepCheckLeavesLogicOnlyStaleToTheBudgetedPass).
func TestReenrichWorker_StaleSetYieldsToChangeDrivenWork(t *testing.T) {
	for _, corpus := range []bool{false, true} {
		priority := reenrichPriorityFor(corpus)
		require.Greater(t, priority, river.PriorityDefault, "a logic re-score never ties a fresh change")
	}
	deep := &fakePending{depth: reenrichQueueCeiling}
	w := batchWorker(&limitPager{ids: []string{"f-1"}}, deep)
	next, err := w.round(batchCtx(t), corpusRound(""))
	require.NoError(t, err)
	require.Empty(t, deep.ids, "a deep backlog admits no corpus re-score")
	require.Equal(t, 1, next.Skips)
}

// The walks before the corpus are small and the most likely to change, so
// they are admitted over a deep backlog: a severity-raising fix reaches the
// known-exploited and page-band findings even while the corpus walk waits.
func TestReenrichWorker_UrgentWalksIgnoreTheBacklogSkip(t *testing.T) {
	deep := &fakePending{depth: reenrichQueueCeiling, freshBacklog: enrichwork.Backlog{Rows: reenrichIdleFreshRows}}
	marker := &fakeMarker{bandPages: map[string][][]string{"page": {{"p-1"}}}}
	w := &ReenrichWorker{findings: &fakePager{kevPages: [][]string{{"kev-1"}}}, cache: marker,
		pending: func(context.Context) reenrichPending { return deep }}
	kev := ReenrichAllArgs{Cutoff: time.Now().Unix(), Version: enrichcache.LogicVersion}
	next, err := w.round(batchCtx(t), kev)
	require.NoError(t, err)
	require.Equal(t, []string{"kev-1"}, deep.ids)
	require.Zero(t, next.Skips)

	next, err = w.round(batchCtx(t), *next)
	require.NoError(t, err)
	require.Equal(t, []string{"kev-1", "p-1"}, deep.ids, "the band walk is admitted over the deep backlog too")
	require.Equal(t, "page", next.Urgent)
}

// A new pass walks, in order: the known-exploited findings, the bump's
// declared hot scope, the stale page band, the stale high band, then the
// corpus. The order follows how likely a finding is to change, not only its
// stored band; an empty walk costs no round.
func TestReenrichWorker_PassOrder(t *testing.T) {
	require.Equal(t, []string{string(enrich.BandPage), string(enrich.BandHigh)}, reenrichUrgentBands)
	marker := &fakeMarker{bandPages: map[string][][]string{
		"page": {{"p-1", "p-2"}},
		"high": {{"h-1"}},
	}}
	pager := &fakePager{kevPages: [][]string{{"kev-1"}}, scopedPages: [][]string{{"s-1"}}, pages: [][]string{{"c-1"}}}
	pending := &fakePending{}
	scope := enrichcache.HotScope{Sources: []string{"vm_vuln"}, CheckIDs: []string{"CVE-2024-0001"}}
	w := &ReenrichWorker{findings: pager, cache: marker, hot: &scope, pending: func(context.Context) reenrichPending { return pending }}

	// The boot trigger's round 0 carries no version, so it starts a new pass.
	next, err := w.round(batchCtx(t), ReenrichAllArgs{})
	require.NoError(t, err)
	require.Equal(t, []string{"kev-1"}, pending.ids, "known-exploited first")
	require.Empty(t, next.Urgent)

	// KEV exhausted: the hot scope is walked in the same round.
	next, err = w.round(batchCtx(t), *next)
	require.NoError(t, err)
	require.Equal(t, []string{"kev-1", "s-1"}, pending.ids)
	require.Equal(t, reenrichPhaseHot, next.Urgent)
	require.Equal(t, []enrichcache.HotScope{scope}, pager.scopes)

	next, err = w.round(batchCtx(t), *next)
	require.NoError(t, err)
	require.Equal(t, []string{"kev-1", "s-1", "p-1", "p-2"}, pending.ids, "then the stale page band")
	require.Equal(t, "page", next.Urgent)

	next, err = w.round(batchCtx(t), *next)
	require.NoError(t, err)
	require.Equal(t, []string{"kev-1", "s-1", "p-1", "p-2", "h-1"}, pending.ids, "then the stale high band")
	require.Equal(t, "high", next.Urgent)
	require.Zero(t, pager.calls, "the corpus waits for every walk before it")

	next, err = w.round(batchCtx(t), *next)
	require.NoError(t, err)
	require.True(t, next.Corpus, "every walk before the corpus is done")
	require.Empty(t, next.Urgent)
	_, err = w.round(batchCtx(t), *next)
	require.NoError(t, err)
	require.Equal(t, []string{"kev-1", "s-1", "p-1", "p-2", "h-1", "c-1"}, pending.ids)
	require.Equal(t, []int{enrichSweepPriority, enrichSweepPriority, enrichSweepPriority, enrichSweepPriority, enrichSweepPriority, reenrichPriority},
		pending.priorities, "the walks before the corpus wait only behind fresh changes")

	// With no hot scope declared, the KEV walk goes straight to the bands.
	bandsOnly := &fakeMarker{bandPages: map[string][][]string{"page": {{"p-9"}}}}
	empty := enrichcache.HotScope{}
	plain := &fakePager{}
	w = &ReenrichWorker{findings: plain, cache: bandsOnly, hot: &empty, pending: func(context.Context) reenrichPending { return &fakePending{} }}
	next, err = w.round(batchCtx(t), ReenrichAllArgs{Cutoff: time.Now().Unix(), Version: enrichcache.LogicVersion})
	require.NoError(t, err)
	require.Equal(t, "page", next.Urgent)
	require.Empty(t, plain.scopes, "an empty scope is never walked")
}

// The stale count is visible every productive round, in the log and the
// metric, and a failed count reads as unknown, never as nothing left.
func TestReenrichWorker_ReportsStaleProgress(t *testing.T) {
	obs := &fakeReenrichObserver{}
	w := batchWorker(&limitPager{ids: []string{"f-1", "f-2"}}, &fakePending{})
	w.cache, w.metrics = &fakeMarker{stale: 42}, obs
	_, err := w.round(batchCtx(t), corpusRound(""))
	require.NoError(t, err)
	require.Equal(t, []int{42}, obs.stale)
	require.Equal(t, []bool{true}, obs.known)
	require.Equal(t, 2, obs.admitted)

	w.cache = &fakeMarker{stale: 0, staleErr: errors.New("pg down")}
	_, err = w.round(batchCtx(t), corpusRound(""))
	require.NoError(t, err, "progress is reporting, not the round's work")
	require.Equal(t, []bool{true, false}, obs.known, "an unread count is unknown, not zero stale")
}

// The periodic trigger is registered, routed to the reenrich lane and does
// nothing in a process with no pass wired.
func TestReenrichTrigger_IsPeriodicOnTheReenrichLane(t *testing.T) {
	require.Equal(t, queueReenrich, ReenrichTriggerArgs{}.InsertOpts().Queue)
	_, _, runOnStart := periodicByKind(t, buildPeriodicJobs(PeriodicConfig{}), ReenrichTriggerArgs{}.Kind())
	require.False(t, runOnStart, "the worker's boot runs the same check")
	require.NoError(t, (&ReenrichTriggerWorker{}).Work(t.Context(), &river.Job[ReenrichTriggerArgs]{}))
}

// limitPager serves a sorted corpus by cursor and honours the limit, as the
// real id-ordered pages do, and records the limits it was asked for.
type limitPager struct {
	ids    []string
	limits []int
}

func (p *limitPager) OpenIDsBehindCutoff(_ context.Context, _ time.Time, afterID string, limit int) ([]string, error) {
	p.limits = append(p.limits, limit)
	start := 0
	for start < len(p.ids) && p.ids[start] <= afterID {
		start++
	}
	return p.ids[start:min(start+limit, len(p.ids))], nil
}

func (p *limitPager) OpenKEVIDsBehindCutoff(context.Context, time.Time, string, int) ([]string, error) {
	return nil, nil
}

func (p *limitPager) OpenScopedIDsBehindCutoff(context.Context, time.Time, []string, []string, string, int) ([]string, error) {
	return nil, nil
}

type fakeReenrichObserver struct {
	stale    []int
	known    []bool
	admitted int
}

func (f *fakeReenrichObserver) ObserveStaleLogic(n int, known bool) {
	f.stale, f.known = append(f.stale, n), append(f.known, known)
}

func (f *fakeReenrichObserver) ObserveReenrichAdmitted(n int) { f.admitted += n }
