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
