package jobs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
)

var statsNow = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

// pendingStats is a batch of n ids, first added oldest ago and last added
// lastAdd ago.
func pendingStats(n int, oldest, lastAdd time.Duration) correlatePendingStats {
	return correlatePendingStats{
		rows: n, bytes: n * correlateIDBytes("id-0000"),
		oldest: statsNow.Add(-oldest), lastAdd: statsNow.Add(-lastAdd), now: statsNow,
	}
}

// The coalescer keeps today's timing: hold a batch while syncs still add to it
// (the quiet period), never past the maximum wait, and never at the size
// threshold.
func TestCorrelatePendingStats_Settling(t *testing.T) {
	for name, tc := range map[string]struct {
		stats    correlatePendingStats
		settling bool
	}{
		"nothing pending":                      {pendingStats(0, 0, 0), false},
		"just added":                           {pendingStats(2, 0, 0), true},
		"one second short of the quiet period": {pendingStats(2, correlateCoalesceQuiet, correlateCoalesceQuiet-time.Second), true},
		"quiet for the quiet period":           {pendingStats(2, correlateCoalesceQuiet, correlateCoalesceQuiet), false},
		"still arriving but waited the max":    {pendingStats(2, correlateCoalesceMaxWait, 0), false},
		"one short of the size threshold":      {pendingStats(maxPartialCorrelateIDs-1, 0, 0), true},
		"at the size threshold":                {pendingStats(maxPartialCorrelateIDs, 0, 0), false},
		"past the size threshold":              {pendingStats(maxPartialCorrelateIDs+1, 0, 0), false},
		"past the byte limit": {correlatePendingStats{rows: 1, bytes: maxPartialCorrelateBytes,
			oldest: statsNow, lastAdd: statsNow, now: statsNow}, false},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.settling, tc.stats.settling())
		})
	}
}

func TestCorrelatePendingStats_Overflows(t *testing.T) {
	require.False(t, pendingStats(maxPartialCorrelateIDs, 0, 0).overflows(), "a full partial still fits")
	require.True(t, pendingStats(maxPartialCorrelateIDs+1, 0, 0).overflows())
	require.True(t, correlatePendingStats{rows: 1, bytes: maxPartialCorrelateBytes - 31}.overflows())
	require.False(t, correlatePendingStats{rows: 1, bytes: maxPartialCorrelateBytes - 32}.overflows())
}

type listedCorrelateJobs struct{ jobs []*rivertype.JobRow }

func (l listedCorrelateJobs) JobList(context.Context, *river.JobListParams) (*river.JobListResult, error) {
	return &river.JobListResult{Jobs: l.jobs}, nil
}

var (
	runningFull  = &rivertype.JobRow{State: rivertype.JobStateRunning, EncodedArgs: []byte("{}")}
	pendingFull  = &rivertype.JobRow{State: rivertype.JobStateAvailable, EncodedArgs: []byte("{}")}
	queuedPart   = &rivertype.JobRow{State: rivertype.JobStateAvailable, EncodedArgs: []byte(`{"changed_ids":["x"]}`)}
	busyLane     = listedCorrelateJobs{[]*rivertype.JobRow{runningFull}}
	idleLane     = listedCorrelateJobs{}
	coveredLane  = listedCorrelateJobs{[]*rivertype.JobRow{pendingFull}}
	partialsOnly = listedCorrelateJobs{[]*rivertype.JobRow{queuedPart}}
)

// deepLane holds correlateQueueMax queued partials and no full sweep.
func deepLane() listedCorrelateJobs {
	jobs := make([]*rivertype.JobRow, correlateQueueMax)
	for i := range jobs {
		jobs[i] = queuedPart
	}
	return listedCorrelateJobs{jobs}
}

func TestPlanCorrelateFlush(t *testing.T) {
	quiet := pendingStats(2, correlateCoalesceQuiet, correlateCoalesceQuiet)
	waited := pendingStats(2, correlateCoalesceMaxWait, correlateCoalesceQuiet)
	ab := []string{"a", "b"}
	for name, tc := range map[string]struct {
		stats   correlatePendingStats
		claimed []string
		lane    jobLister
		want    correlateFlushAction
	}{
		"idle lane flushes a quiet batch":                   {quiet, ab, idleLane, flushPartial},
		"busy lane holds a batch younger than the max wait": {quiet, ab, busyLane, flushHold},
		"busy lane flushes at the max wait":                 {waited, ab, busyLane, flushPartial},
		"queued partials alone do not cover a change":       {waited, ab, partialsOnly, flushPartial},
		"a pending full sweep covers the batch":             {quiet, ab, coveredLane, flushDrop},
		"overflow promotes to one full follow-up":           {pendingStats(maxPartialCorrelateIDs+1, 0, 0), makeBatchIDs(maxPartialCorrelateIDs + 1), idleLane, flushFull},
		"an oversized claim promotes to full":               {quiet, []string{strings.Repeat("x", maxPartialCorrelateBytes/6)}, idleLane, flushFull},
		"overflow with a pending full sweep is covered":     {pendingStats(maxPartialCorrelateIDs+1, 0, 0), makeBatchIDs(maxPartialCorrelateIDs + 1), coveredLane, flushDrop},
		"a running full sweep never absorbs an overflow":    {pendingStats(maxPartialCorrelateIDs+1, 0, 0), makeBatchIDs(maxPartialCorrelateIDs + 1), busyLane, flushFull},
		"a deep lane promotes to full":                      {quiet, ab, deepLane(), flushFull},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := planCorrelateFlush(t.Context(), tc.stats, tc.claimed, tc.lane)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// A lane that cannot be read is unknown, never idle: the claim rolls back.
func TestPlanCorrelateFlush_UnknownLaneHolds(t *testing.T) {
	quiet := pendingStats(2, correlateCoalesceQuiet, correlateCoalesceQuiet)
	for name, lane := range map[string]jobLister{
		"lane unreadable":   fakeJobLister{err: errors.New("pg down")},
		"coverage unknown":  fakeJobLister{jobs: 1},
		"overflow coverage": fakeJobLister{jobs: correlateQueueMax},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := planCorrelateFlush(t.Context(), quiet, []string{"a"}, lane)
			require.Error(t, err)
			require.Equal(t, flushHold, got)
		})
	}
}

type recordingInvalidations struct {
	mu        sync.Mutex
	ids       [][]string
	runs      []int64
	ctxErr    []error
	remaining []time.Duration
	err       error
}

func (r *recordingInvalidations) Add(ctx context.Context, ids []string, run changeRun) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ids = append(r.ids, ids)
	r.runs = append(r.runs, run.ID)
	r.ctxErr = append(r.ctxErr, ctx.Err())
	deadline, _ := ctx.Deadline()
	r.remaining = append(r.remaining, time.Until(deadline))
	return r.err
}

// A sync finishing inside the shutdown grace window has a cancelled job
// context; its invalidations must still be written, within a bound.
func TestSyncEnqueuePartialCorrelate_WritesOnDetachedContext(t *testing.T) {
	rec := &recordingInvalidations{}
	w := &SyncWorker{pending: rec}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.NoError(t, w.enqueuePartialCorrelate(ctx, []string{"a"}, changeRun{ID: 42}))
	require.Equal(t, [][]string{{"a"}}, rec.ids)
	require.Equal(t, []int64{42}, rec.runs, "the invalidation names the sync run")
	require.NoError(t, rec.ctxErr[0], "the write must not inherit the job's cancellation")
	require.Positive(t, rec.remaining[0])
	require.LessOrEqual(t, rec.remaining[0], correlatePendingWriteTimeout)
}

func TestSyncEnqueuePartialCorrelate_ReturnsWriteError(t *testing.T) {
	w := &SyncWorker{pending: &recordingInvalidations{err: errors.New("pg down")}}
	require.ErrorContains(t, w.enqueuePartialCorrelate(t.Context(), []string{"a"}, changeRun{ID: 1}), "pg down")
}

func TestSyncEnqueuePartialCorrelate_NothingToRecord(t *testing.T) {
	rec := &recordingInvalidations{}
	require.NoError(t, (&SyncWorker{pending: rec}).enqueuePartialCorrelate(t.Context(), nil, changeRun{ID: 1}))
	require.Empty(t, rec.ids)
	require.NoError(t, (&SyncWorker{}).enqueuePartialCorrelate(t.Context(), []string{"a"}, changeRun{ID: 1}), "no store wired")
}

func makeBatchIDs(n int) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("id-%d", i)
	}
	return ids
}
