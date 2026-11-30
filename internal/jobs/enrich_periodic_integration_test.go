//go:build integration

package jobs

import (
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
)

// Exercise actual constructor options and River uniqueness without waiting for
// a real fifteen-minute tick. This proves scheduling semantics, not freshness.
func TestEnrichPeriodicStartupDelayAndRecurringSingleton(t *testing.T) {
	client, _ := isolatedRiverClient(t)
	job := newEnrichSweepPeriodic(0)
	args, opts, start := periodicByKind(t, []*river.PeriodicJob{job}, "enrich_sweep")
	require.True(t, start)
	first, err := client.Insert(t.Context(), args, opts)
	require.NoError(t, err)
	require.Equal(t, rivertype.JobStateScheduled, first.Job.State)
	require.Greater(t, time.Until(first.Job.ScheduledAt), 7*time.Minute)

	args, opts, _ = periodicByKind(t, []*river.PeriodicJob{job}, "enrich_sweep")
	require.Nil(t, opts)
	overlap, err := client.Insert(t.Context(), args, opts)
	require.NoError(t, err)
	require.True(t, overlap.UniqueSkippedAsDuplicate)
	require.Equal(t, first.Job.ID, overlap.Job.ID)
	require.Equal(t, first.Job.ScheduledAt, overlap.Job.ScheduledAt)

	// Finalize the isolated pending job through River; the next tick may start
	// immediately. Production running jobs are never cancelled by this policy.
	_, err = client.JobCancel(t.Context(), first.Job.ID)
	require.NoError(t, err)
	args, opts, _ = periodicByKind(t, []*river.PeriodicJob{job}, "enrich_sweep")
	before := time.Now()
	next, err := client.Insert(t.Context(), args, opts)
	require.NoError(t, err)
	require.False(t, next.UniqueSkippedAsDuplicate)
	require.Equal(t, rivertype.JobStateAvailable, next.Job.State)
	require.WithinDuration(t, before, next.Job.ScheduledAt, 5*time.Second)
	require.Equal(t, queueEnrich, next.Job.Queue)
	require.Equal(t, first.Job.MaxAttempts, next.Job.MaxAttempts)

	// A new process/leader-local registration has its own startup stagger, but
	// cannot stack another sweep while the existing one is still pending.
	args, opts, _ = periodicByKind(t, []*river.PeriodicJob{newEnrichSweepPeriodic(0)}, "enrich_sweep")
	restarted, err := client.Insert(t.Context(), args, opts)
	require.NoError(t, err)
	require.True(t, restarted.UniqueSkippedAsDuplicate)
	require.Equal(t, next.Job.ID, restarted.Job.ID)
	require.Equal(t, next.Job.ScheduledAt, restarted.Job.ScheduledAt)
}
