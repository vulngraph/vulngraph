package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// A sync the worker's own shutdown cut off (a deploy) records as interrupted;
// the same cancellation with the process up, or any failure that is not the
// job's context being cancelled, stays an error.
func TestRecordSync_ShutdownCancellationIsInterrupted(t *testing.T) {
	canceledErr := fmt.Errorf("load-set marker: Begin: Update: begin: %w", context.Canceled)
	for name, tc := range map[string]struct {
		shutdown, jobCanceled bool
		runErr                error
		interrupted           bool
	}{
		"deploy cut the sync":               {shutdown: true, jobCanceled: true, runErr: canceledErr, interrupted: true},
		"cancelled while the process is up": {shutdown: false, jobCanceled: true, runErr: canceledErr},
		"shutdown began, the job still ran": {shutdown: true, jobCanceled: false, runErr: errors.New("AccessDenied")},
		"no shutdown signal on the context": {jobCanceled: true, runErr: canceledErr},
		"a deadline is not a shutdown":      {shutdown: true, jobCanceled: true, runErr: fmt.Errorf("collect: %w", context.DeadlineExceeded)},
		"a real failure joined with the cancellation": {shutdown: true, jobCanceled: true,
			runErr: errors.Join(errors.New("AccessDenied"), canceledErr)},
		"two wrapped cancellations are still one": {shutdown: true, jobCanceled: true, runErr: errors.Join(canceledErr, canceledErr), interrupted: true},
	} {
		t.Run(name, func(t *testing.T) {
			root, stop := context.WithCancel(t.Context())
			defer stop()
			base := root
			if name != "no shutdown signal on the context" {
				base = WithShutdownSignal(root)
			}
			// River detaches the job context from the start context but keeps its values.
			job, cancelJob := context.WithCancel(context.WithoutCancel(base))
			defer cancelJob()
			if tc.shutdown {
				stop()
			}
			if tc.jobCanceled {
				cancelJob()
			}
			rec := &fakeSyncRecorder{}
			require.NoError(t, recordSync(job, rec, "conn", tc.runErr, false, false))
			require.ErrorIs(t, rec.runErr, tc.runErr)
			require.Equal(t, tc.interrupted, errors.Is(rec.runErr, connector.ErrSyncInterrupted))
		})
	}
}

// River stops a job with a cause ("stop initiated") and the ClickHouse driver
// returns context.Cause, so the leaf of a deploy-cut sync is that cause, not
// context.Canceled. It is still the shutdown, not a failure; a different
// error leaf is not.
func TestRecordSync_ShutdownCauseIsInterrupted(t *testing.T) {
	errStop := errors.New("stop initiated")
	for name, tc := range map[string]struct {
		runErr      error
		interrupted bool
	}{
		"the stop cause is the leaf": {runErr: fmt.Errorf("record findings: Select: query: %w", errStop), interrupted: true},
		"a different failure":        {runErr: fmt.Errorf("query: %w", errors.New("Code: 241"))},
		"the cause joined with a real failure": {
			runErr: errors.Join(fmt.Errorf("query: %w", errStop), errors.New("AccessDenied"))},
	} {
		t.Run(name, func(t *testing.T) {
			root, stop := context.WithCancel(t.Context())
			job, cancelJob := context.WithCancelCause(context.WithoutCancel(WithShutdownSignal(root)))
			stop()
			cancelJob(errStop)
			rec := &fakeSyncRecorder{}
			require.NoError(t, recordSync(job, rec, "conn", tc.runErr, false, false))
			require.ErrorIs(t, rec.runErr, tc.runErr)
			require.Equal(t, tc.interrupted, errors.Is(rec.runErr, connector.ErrSyncInterrupted))
		})
	}
}

// A successful sync is never marked interrupted, shutdown or not.
func TestRecordSync_SuccessDuringShutdownIsNotInterrupted(t *testing.T) {
	root, stop := context.WithCancel(t.Context())
	job := context.WithoutCancel(WithShutdownSignal(root))
	stop()
	rec := &fakeSyncRecorder{}
	require.NoError(t, recordSync(job, rec, "conn", nil, true, false))
	require.NoError(t, rec.runErr)
	require.True(t, rec.cleanNoOp)
}
