package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// A build admitted at the last moment of the admission window must still have
// its whole execution budget before River's job timeout.
func TestEngineRebuildWorker_AdmittedLateBuildKeepsExecutionBudget(t *testing.T) {
	w := &EngineRebuildWorker{}
	jobCtx, cancel := context.WithTimeout(t.Context(), w.Timeout(nil))
	defer cancel()
	deadline, _ := jobCtx.Deadline()

	var latestStart time.Time
	w.engine = EngineSyncFn(func(ctx context.Context) error {
		latestStart = worklimit.LatestStart(ctx)
		return nil
	})
	require.NoError(t, w.Work(jobCtx, &river.Job[EngineRebuildArgs]{JobRow: &rivertype.JobRow{}}))
	require.False(t, latestStart.IsZero(), "graph admission must be bounded")
	require.GreaterOrEqual(t, deadline.Sub(latestStart), graphExecution)
}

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

// The capacity middleware wraps every kind, graph_rebuild included, and
// snoozes whatever wraps ErrDeferred, so the policy is tested through it.
func TestEngineRebuildWorker_DeferralPolicyThroughCapacityMiddleware(t *testing.T) {
	job := &river.Job[EngineRebuildArgs]{JobRow: &rivertype.JobRow{}}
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
			w := &EngineRebuildWorker{engine: EngineSyncFn(func(context.Context) error { return tt.err })}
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

func TestEngineRebuildWorker_EmptyGraphAsksForAdmissionPriority(t *testing.T) {
	job := &river.Job[EngineRebuildArgs]{JobRow: &rivertype.JobRow{}}
	tests := []struct {
		name  string
		state EngineState
		want  bool
	}{
		{"empty graph", fakeEngineState{ready: true, nodes: 0}, true},
		{"graph not ready", fakeEngineState{ready: false, nodes: 5}, true},
		{"unknown state", nil, true},
		{"populated graph", fakeEngineState{ready: true, nodes: 5}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got bool
			w := &EngineRebuildWorker{engineState: tt.state, engine: EngineSyncFn(func(ctx context.Context) error {
				got = worklimit.AdmissionPriority(ctx)
				return nil
			})}
			require.NoError(t, w.Work(t.Context(), job))
			require.Equal(t, tt.want, got)
		})
	}
}
