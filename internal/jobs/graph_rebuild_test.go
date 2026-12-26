package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/worklimit"
)

type trackedRefreshFn func(context.Context) error

func (f trackedRefreshFn) RequestAndWait(ctx context.Context) error { return f(ctx) }

// The admission window must outlast every light job, or the drain the graph
// phase waits for could outlive it.
func TestGraphAdmissionOutlastsEveryLightJob(t *testing.T) {
	for kind, reg := range capacityJobKinds {
		class, managed := capacityClass(kind)
		if !managed || class == worklimit.Correlate || class == worklimit.Bulk {
			continue
		}
		require.LessOrEqual(t, reg.executionTimeout+longJobAdmissionSlack, graphAdmission, kind)
	}
}

// An untracked graph_rebuild, enqueued before engines pulled their rebuilds,
// drains as a no-op instead of syncing or failing.
func TestEngineRebuildWorker_UntrackedJobIsANoOp(t *testing.T) {
	called := false
	w := &EngineRebuildWorker{refresh: trackedRefreshFn(func(context.Context) error { called = true; return nil })}
	require.NoError(t, w.Work(t.Context(), &river.Job[EngineRebuildArgs]{JobRow: &rivertype.JobRow{}}))
	require.False(t, called)
}

// The capacity middleware wraps every kind, graph_rebuild included, and
// snoozes whatever wraps ErrDeferred, so the tracked stage's policy is tested
// through it.
func TestEngineRebuildWorker_DeferralPolicyThroughCapacityMiddleware(t *testing.T) {
	job := &river.Job[EngineRebuildArgs]{JobRow: &rivertype.JobRow{}, Args: EngineRebuildArgs{RefreshID: 9}}
	row := &rivertype.JobRow{Kind: EngineRebuildArgs{}.Kind()}
	controller := worklimit.New(func() (worklimit.Sample, error) { return worklimit.Sample{}, errors.New("unused") })
	boom := errors.New("clickhouse unavailable")
	tests := []struct {
		name   string
		err    error
		snooze bool
	}{
		{"admission window expired", fmt.Errorf("%w: admission deadline: %w", worklimit.ErrDeferred, context.DeadlineExceeded), true},
		{"stale telemetry", fmt.Errorf("%w: resource pressure or unknown telemetry", worklimit.ErrDeferred), true},
		{"cooldown after a headroom refusal", fmt.Errorf("%w: previous graph allocation could not fit", worklimit.ErrDeferred), true},
		{"headroom refused after the load-set read", fmt.Errorf("%w: %w: requires 1 additional bytes", worklimit.ErrDeferred, worklimit.ErrNoHeadroom), false},
		{"memory pressure cancel", fmt.Errorf("%w: %w: memory pressure", worklimit.ErrDeferred, worklimit.ErrNoHeadroom), false},
		{"real error", boom, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := &EngineRebuildWorker{refresh: trackedRefreshFn(func(context.Context) error { return tt.err })}
			err := newCapacityMiddleware(controller).Work(t.Context(), row, func(ctx context.Context) error {
				return w.Work(ctx, job)
			})
			var snooze *river.JobSnoozeError
			if tt.snooze {
				require.ErrorAs(t, err, &snooze)
				require.Equal(t, worklimit.RetryAfter, snooze.Duration)
				return
			}
			require.Error(t, err)
			require.NotErrorAs(t, err, &snooze)
			require.NotErrorIs(t, err, worklimit.ErrDeferred, "a deferral that wraps ErrDeferred is snoozed by the middleware")
		})
	}
}
