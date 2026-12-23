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

func TestEngineRebuildWorker_DeferralSnoozesAndRealErrorFails(t *testing.T) {
	job := &river.Job[EngineRebuildArgs]{JobRow: &rivertype.JobRow{}}

	deferred := &EngineRebuildWorker{engine: EngineSyncFn(func(context.Context) error {
		return fmt.Errorf("graph sync: %w: admission deadline", worklimit.ErrDeferred)
	})}
	var snooze *river.JobSnoozeError
	require.ErrorAs(t, deferred.Work(t.Context(), job), &snooze)
	require.Equal(t, worklimit.RetryAfter, snooze.Duration)

	boom := errors.New("clickhouse unavailable")
	failing := &EngineRebuildWorker{engine: EngineSyncFn(func(context.Context) error { return boom })}
	err := failing.Work(t.Context(), job)
	require.ErrorIs(t, err, boom)
	require.NotErrorAs(t, err, &snooze)
}
