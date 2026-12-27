package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

// Each kind's rescue age, measured from its fetch: the short-lane kinds
// are rescued in minutes; every other kind keeps today's River age.
func TestRescueAgesPerKind(t *testing.T) {
	mw := newCapacityMiddleware(nil)
	want := map[string]time.Duration{
		enrichwork.EnrichBatchArgs{}.Kind():  11 * time.Minute,
		enrichwork.RescoreBatchArgs{}.Kind(): 11 * time.Minute,
		SyncConnectorArgs{}.Kind():           46 * time.Minute,
		SyncScopeArgs{}.Kind():               21 * time.Minute,
	}
	for kind, reg := range capacityJobKinds {
		age, short := want[kind]
		if !short {
			require.Zero(t, reg.rescueAge, "%s is rescued by River alone", kind)
			age = max(capacityRescueAfter, reg.timeout)
		} else {
			require.Equal(t, age, reg.rescueAge, kind)
		}
		require.Equal(t, age, rescueHorizon(mw.rescueAfter, reg), "the capacity horizon is the rescue age for %s", kind)
	}
	require.Equal(t, want, shortRescueAges())
}

// fakeStuck serves River's stuck-job read from rows and records the rescue.
type fakeStuck struct {
	rows    []*rivertype.JobRow
	rescued []*riverdriver.JobRescueManyParams
	readErr error
}

func (f *fakeStuck) JobGetStuck(_ context.Context, p *riverdriver.JobGetStuckParams) ([]*rivertype.JobRow, error) {
	if f.readErr != nil {
		return nil, f.readErr
	}
	var out []*rivertype.JobRow
	for _, row := range f.rows {
		if row.ID > p.AfterID && row.AttemptedAt.Before(p.StuckHorizon) && len(out) < p.Max {
			out = append(out, row)
		}
	}
	return out, nil
}

func (f *fakeStuck) JobRescueMany(_ context.Context, p *riverdriver.JobRescueManyParams) (*struct{}, error) {
	f.rescued = append(f.rescued, p)
	return &struct{}{}, nil
}

func runningJob(id int64, kind string, ran time.Duration, attempt, maxAttempts int, now time.Time) *rivertype.JobRow {
	at := now.Add(-ran)
	return &rivertype.JobRow{ID: id, Kind: kind, State: rivertype.JobStateRunning, AttemptedAt: &at,
		Attempt: attempt, MaxAttempts: maxAttempts, Metadata: []byte("{}"), ScheduledAt: now.Add(-time.Hour)}
}

func TestRescueShortKinds(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	batch, sync := enrichwork.EnrichBatchArgs{}.Kind(), SyncConnectorArgs{}.Kind()
	cancelled := runningJob(6, batch, 20*time.Minute, 1, 3, now)
	cancelled.Metadata = []byte(`{"cancel_attempted_at":"2026-12-26T11:50:00Z"}`)
	stuck := &fakeStuck{rows: []*rivertype.JobRow{
		runningJob(1, batch, 12*time.Minute, 1, 3, now),                  // killed batch: retried
		runningJob(2, batch, 10*time.Minute, 1, 3, now),                  // still inside its age
		runningJob(3, sync, 47*time.Minute, 3, 3, now),                   // killed sync, out of attempts: discarded
		runningJob(4, sync, 30*time.Minute, 1, 3, now),                   // a live sync
		runningJob(5, CorrelateArgs{}.Kind(), 50*time.Minute, 1, 2, now), // River's hour still applies
		cancelled,
	}}
	n, err := rescueShortKinds(t.Context(), stuck, shortRescueAges(), now)
	require.NoError(t, err)
	require.Equal(t, 2, n)

	byID := map[int64]string{}
	for _, p := range stuck.rescued {
		require.Len(t, p.ID, 1)
		byID[p.ID[0]] = p.State[0]
		var attemptErr rivertype.AttemptError
		require.NoError(t, json.Unmarshal(p.Error[0], &attemptErr))
		require.Contains(t, attemptErr.Error, "rescued")
		switch p.ID[0] {
		case 1:
			require.Equal(t, now.Add(-11*time.Minute), p.StuckHorizon)
			require.Nil(t, p.FinalizedAt[0])
		case 3:
			require.Equal(t, now.Add(-46*time.Minute), p.StuckHorizon)
			require.Equal(t, now, *p.FinalizedAt[0])
		}
	}
	require.Equal(t, map[int64]string{1: string(rivertype.JobStateRetryable), 3: string(rivertype.JobStateDiscarded)}, byID)
}

func TestRescueShortKinds_ReadErrorRescuesNothing(t *testing.T) {
	stuck := &fakeStuck{readErr: errors.New("pg down")}
	n, err := rescueShortKinds(t.Context(), stuck, shortRescueAges(), time.Now())
	require.Error(t, err)
	require.Zero(t, n)
	require.Empty(t, stuck.rescued)
}

// A sync the worker's own shutdown cut off snoozes, which spends no attempt;
// every other failure stays an error.
func TestInterruptedSnooze(t *testing.T) {
	root, stop := context.WithCancel(context.Background())
	stop()
	shutdownJob, cancelJob := context.WithCancel(context.WithoutCancel(WithShutdownSignal(root)))
	cancelJob()

	var snooze *river.JobSnoozeError
	require.ErrorAs(t, interruptedSnooze(shutdownJob, context.Canceled), &snooze)
	require.Zero(t, snooze.Duration)

	require.Nil(t, interruptedSnooze(shutdownJob, errors.Join(context.Canceled, errors.New("throttled"))), "a real failure joined with the cancellation")
	up, cancelUp := context.WithCancel(WithShutdownSignal(context.Background()))
	cancelUp()
	require.Nil(t, interruptedSnooze(up, context.Canceled), "a cancellation while the process is up")
	expired, cancelExpired := context.WithTimeout(WithShutdownSignal(root), 0)
	defer cancelExpired()
	require.Nil(t, interruptedSnooze(expired, context.DeadlineExceeded), "a job timeout")
	require.Nil(t, interruptedSnooze(t.Context(), nil))
}
