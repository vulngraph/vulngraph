package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// A full sweep that snoozed on capacity must be fetched before the partials
// queued meanwhile: River orders by priority before scheduled_at.
func TestCorrelatePriorityPutsFullSweepsFirst(t *testing.T) {
	full := CorrelateArgs{}.InsertOpts()
	partial := CorrelateArgs{ChangedIDs: []string{"a"}}.InsertOpts()
	tracked := CorrelateArgs{ChangedIDs: []string{"a"}, RefreshID: 7}.InsertOpts()
	require.Less(t, max(full.Priority, river.PriorityDefault), partial.Priority)
	require.Equal(t, queueCorrelate, partial.Queue)
	require.Equal(t, full.Priority, tracked.Priority, "a person's tracked refresh is not put behind full sweeps")
}

// A job that waited out its latest start says so: River shows it running the
// whole time and the job itself logs nothing. A refusal under memory pressure
// before that recurs every snooze and is no warning.
func TestCapacityMiddlewareLogsAnAdmissionDeferral(t *testing.T) {
	controller := worklimit.New(func() (worklimit.Sample, error) {
		return worklimit.Sample{At: time.Now(), MemoryKnown: true, MemoryLimit: 1000, MemoryUsed: 950}, nil
	})
	controller.Refresh()
	mw := newCapacityMiddleware(controller)
	run := func(job *rivertype.JobRow) string {
		return captureLog(t, func() {
			err := mw.Work(t.Context(), job, func(context.Context) error { return nil })
			var snooze *river.JobSnoozeError
			require.ErrorAs(t, err, &snooze)
		})
	}
	out := run(&rivertype.JobRow{ID: 4, Kind: CorrelateArgs{}.Kind()})
	require.NotContains(t, out, "latest start", "a pressure refusal is not a missed deadline")
	require.Contains(t, logLineWith(t, out, "job deferred by worker capacity"), `"level":"debug"`)

	long := time.Now().Add(-2 * capacityRescueAfter) // its latest start is long past
	line := logLineWith(t, run(&rivertype.JobRow{ID: 5, Kind: CorrelateArgs{}.Kind(), AttemptedAt: &long}),
		"job not admitted before its latest start; snoozing")
	require.Contains(t, line, `"level":"warn"`)
	require.Contains(t, line, `"kind":"correlate"`)
	require.Contains(t, line, `"job_id":5`)
	require.Contains(t, line, `"capacity_state"`)
}

// A holder whose job ignores its cancellation stops renewing at its rescue
// deadline, so the lane passes to another process within a lease TTL instead
// of staying held until the hung process exits.
func TestLeaseMiddleware_HungHolderLetsTheLaneGo(t *testing.T) {
	leases := newMemLeases()
	hung := testLeaseMiddleware(leases)
	hung.rescueAfter = 300 * time.Millisecond
	attempted := time.Now()
	stuck, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- hung.Work(t.Context(), &rivertype.JobRow{ID: 1, Queue: queueCorrelate, Kind: CorrelateArgs{}.Kind(), AttemptedAt: &attempted},
			func(context.Context) error {
				close(stuck)
				<-release // ignores its context
				return nil
			})
	}()
	<-stuck
	other := testLeaseMiddleware(leases)
	require.Eventually(t, func() bool {
		ran := false
		err := other.Work(t.Context(), &rivertype.JobRow{ID: 2, Queue: queueCorrelate}, func(context.Context) error { ran = true; return nil })
		return err == nil && ran
	}, 3*time.Second, 20*time.Millisecond, "the lane must be taken over once the hung holder stops renewing")
	close(release)
	require.NoError(t, <-done)
}
