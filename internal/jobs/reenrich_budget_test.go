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
)

func TestParseReenrichRate(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
		bad  bool
	}{
		{"", DefaultReenrichPerMinute, false},
		{"  ", DefaultReenrichPerMinute, false},
		{"1", 1, false},
		{" 600 ", 600, false},
		{"1500", MaxReenrichPerMinute, false},
		{"0", 0, true},
		{"-1", 0, true},
		{"1501", 0, true},
		{"2.5", 0, true},
		{"fast", 0, true},
	} {
		got, err := ParseReenrichRate(tc.in)
		if tc.bad {
			require.ErrorIs(t, err, ErrInvalidReenrichRate, tc.in)
			continue
		}
		require.NoError(t, err, tc.in)
		require.Equal(t, tc.want, got, tc.in)
	}
}

// The budget is enforced where the pass admits: one round reads and admits at
// most the rate times the round delay, and rounds are a round delay apart. At
// the largest rate a round still stays below the backlog ceiling its own
// backpressure check measures.
func TestReenrichWorker_BudgetBoundsEveryRound(t *testing.T) {
	require.Equal(t, reenrichChunk, reenrichChunkFor(0), "a worker built without a rate runs the default budget")
	require.Equal(t, 1_150, reenrichChunk, "the default keeps the pacing the pass had before it was configurable")
	require.Less(t, reenrichChunkFor(MaxReenrichPerMinute), reenrichQueueCeiling,
		"one round at the largest budget must not fill the backlog it is gated on")

	const perMinute = 40
	corpus := make([]string, 1_000)
	for i := range corpus {
		corpus[i] = fmt.Sprintf("f-%04d", i)
	}
	pager := &limitPager{ids: corpus}
	pending := &fakePending{}
	w := batchWorker(pager, pending)
	w.perMinute = perMinute
	args := corpusRound("")
	for range 3 {
		next, err := w.round(batchCtx(t), args)
		require.NoError(t, err)
		args = *next
	}
	chunk := perMinute * int(reenrichRoundDelay/time.Minute)
	require.Equal(t, []int{chunk, chunk, chunk}, pager.limits)
	require.Len(t, pending.ids, 3*chunk, "three rounds admit three budgets, never the corpus")
	require.Equal(t, corpus[:3*chunk], pending.ids, "rounds walk on from where the last one stopped")
	require.Equal(t, 3*(reenrichCorpusHigh/chunk+1), reenrichMaxRoundsFor(chunk),
		"a smaller budget needs more rounds, so the runaway backstop scales with it")
}

// A big stale set never delays change-driven work: the pass admits at a
// routine priority (below fresh changes, which River and each pending shard
// serve first), cannot fill the shard capacity reserved for fresh changes,
// and skips a round outright while the backlog is deep. The drift sweep, which
// runs at a priority above the pass, leaves a logic-only miss to it
// (TestSweepCheckLeavesLogicOnlyStaleToTheBudgetedPass).
func TestReenrichWorker_StaleSetYieldsToChangeDrivenWork(t *testing.T) {
	for _, corpus := range []bool{false, true} {
		priority := reenrichPriorityFor(corpus)
		require.Greater(t, priority, river.PriorityDefault, "a logic re-score never ties a fresh change")
	}
	deep := &fakePending{depth: reenrichQueueCeiling}
	w := batchWorker(&limitPager{ids: []string{"f-1"}}, deep)
	next, err := w.round(batchCtx(t), corpusRound(""))
	require.NoError(t, err)
	require.Empty(t, deep.ids, "a deep backlog of change-driven work admits no logic re-score")
	require.Equal(t, 1, next.Skips)
}

// A new pass re-scores the stale page band, then the high band, before the
// known-exploited walk and the id-ordered corpus, so the findings a person acts
// on get the new logic first. An empty band costs no round.
func TestReenrichWorker_UrgentBandsFirst(t *testing.T) {
	require.Equal(t, []string{string(enrich.BandPage), string(enrich.BandHigh)}, reenrichUrgentBands)
	marker := &fakeMarker{bandPages: map[string][][]string{
		"page": {{"p-1", "p-2"}},
		"high": {{"h-1"}},
	}}
	pager := &fakePager{kevPages: [][]string{{"kev-1"}}}
	pending := &fakePending{}
	w := &ReenrichWorker{findings: pager, cache: marker, pending: func(context.Context) reenrichPending { return pending }}

	// The boot trigger's round 0 carries no version, so it starts a new pass.
	next, err := w.round(batchCtx(t), ReenrichAllArgs{})
	require.NoError(t, err)
	require.Equal(t, []string{"p-1", "p-2"}, pending.ids)
	require.Equal(t, "page", next.Urgent)
	require.Equal(t, "p-2", next.AfterID)
	require.Equal(t, []int{enrichSweepPriority, enrichSweepPriority}, pending.priorities, "an urgent band waits only behind fresh changes")

	// The page band is exhausted: the high band is walked in the same round.
	next, err = w.round(batchCtx(t), *next)
	require.NoError(t, err)
	require.Equal(t, []string{"p-1", "p-2", "h-1"}, pending.ids)
	require.Equal(t, "high", next.Urgent)
	require.Zero(t, pager.kevCalls, "the KEV walk waits for the urgent bands")

	// Both bands are exhausted: the KEV walk starts from its first id.
	next, err = w.round(batchCtx(t), *next)
	require.NoError(t, err)
	require.Equal(t, []string{"p-1", "p-2", "h-1", "kev-1"}, pending.ids)
	require.Empty(t, next.Urgent)
	require.False(t, next.Corpus)
	require.Equal(t, "kev-1", next.AfterID)
	require.Equal(t, []string{"page", "page", "high", "high"}, marker.bands)

	// A chain scheduled before the band walk existed carries no band and
	// continues its own walk.
	inflight := &fakeMarker{bandPages: map[string][][]string{"page": {{"p-9"}}}}
	w = &ReenrichWorker{findings: &fakePager{pages: [][]string{{"f-1"}}}, cache: inflight, pending: func(context.Context) reenrichPending { return &fakePending{} }}
	_, err = w.round(batchCtx(t), corpusRound(""))
	require.NoError(t, err)
	require.Empty(t, inflight.bands, "an in-flight corpus walk never jumps to a band walk")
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

type fakeReenrichObserver struct {
	stale    []int
	known    []bool
	admitted int
}

func (f *fakeReenrichObserver) ObserveStaleLogic(n int, known bool) {
	f.stale, f.known = append(f.stale, n), append(f.known, known)
}

func (f *fakeReenrichObserver) ObserveReenrichAdmitted(n int) { f.admitted += n }
