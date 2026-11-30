package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

func TestCapacityMiddlewareDefersBeforeCollectorAndPreservesRealErrors(t *testing.T) {
	used := int64(950)
	controller := worklimit.New(func() (worklimit.Sample, error) {
		return worklimit.Sample{At: time.Now(), MemoryKnown: true, MemoryLimit: 1000, MemoryUsed: used}, nil
	})
	controller.Refresh()
	mw := &capacityMiddleware{controller: controller, rescueAfter: capacityRescueAfter}
	calls := 0
	work := func(context.Context) error { calls++; return nil }
	err := mw.Work(context.Background(), &rivertype.JobRow{Kind: SyncConnectorArgs{}.Kind()}, work)
	var snooze *river.JobSnoozeError
	require.ErrorAs(t, err, &snooze)
	require.Equal(t, worklimit.RetryAfter, snooze.Duration)
	require.Zero(t, calls, "no collector Result may be allocated before admission")
	used = 100
	controller.Refresh()
	require.NoError(t, mw.Work(context.Background(), &rivertype.JobRow{Kind: SyncConnectorArgs{}.Kind()}, work))
	require.Equal(t, 1, calls)
	want := errors.New("provider unavailable")
	require.ErrorIs(t, mw.Work(context.Background(), &rivertype.JobRow{Kind: SyncConnectorArgs{}.Kind()}, func(context.Context) error { return want }), want)
}

func TestCapacityGraphOwnsItsLeaseAndPressureIsNotFeedSuccess(t *testing.T) {
	controller := worklimit.New(func() (worklimit.Sample, error) {
		return worklimit.Sample{At: time.Now(), MemoryKnown: true, MemoryLimit: 1000}, nil
	})
	controller.Refresh()
	mw := &capacityMiddleware{controller: controller, rescueAfter: capacityRescueAfter}
	require.NoError(t, mw.Work(context.Background(), &rivertype.JobRow{Kind: LadybugRebuildArgs{}.Kind()}, func(ctx context.Context) error {
		return controller.Run(ctx, worklimit.Graph, func(context.Context) error { return nil })
	}), "graph service must not be nested inside another capacity lease")
	for _, returned := range []error{nil, context.Canceled, worklimit.ErrDeferred} {
		metrics := obs.New()
		observer := &obsMiddleware{m: metrics}
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(worklimit.ErrDeferred)
		_ = observer.Work(ctx, &rivertype.JobRow{Kind: RefreshOSVArgs{}.Kind(), Queue: queueFeeds}, func(context.Context) error { return returned })
		require.Zero(t, testutil.CollectAndCount(metrics.Registry(), "graph_feed_last_success_timestamp_seconds"))
	}
}

func TestCapacityAttemptAgeIncludesAdmissionAndWork(t *testing.T) {
	controller := worklimit.New(func() (worklimit.Sample, error) {
		return worklimit.Sample{At: time.Now(), MemoryKnown: true, MemoryLimit: 1000}, nil
	})
	controller.Refresh()
	mw := &capacityMiddleware{controller: controller, rescueAfter: capacityRescueAfter}
	attempted := time.Now().Add(-time.Hour)
	job := &rivertype.JobRow{Kind: SyncConnectorArgs{}.Kind(), AttemptedAt: &attempted}
	var snooze *river.JobSnoozeError
	require.ErrorAs(t, mw.Work(context.Background(), job, func(context.Context) error { t.Fatal("expired attempt started work"); return nil }), &snooze)
	attempted = time.Now().Add(-58 * time.Minute)
	require.NoError(t, mw.Work(context.Background(), job, func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		require.True(t, deadline.Equal(attempted.Add(59*time.Minute)))
		return nil
	}))
}
