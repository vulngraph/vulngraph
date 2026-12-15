package jobs

import (
	"context"
	"errors"
	"testing"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/codefix"
)

type fakeTracker struct {
	limit int
	calls int
	err   error
}

func (f *fakeTracker) Track(_ context.Context, limit int) (codefix.TrackResult, error) {
	f.limit = limit
	f.calls++
	return codefix.TrackResult{Polled: 1}, f.err
}

func TestCodeFixTrackWorker(t *testing.T) {
	tr := &fakeTracker{}
	require.NoError(t, NewCodeFixTrackWorker(tr).Work(context.Background(), &river.Job[CodeFixTrackArgs]{}))
	require.Equal(t, 1, tr.calls)
	require.Equal(t, codefix.MaxTrackPerRun, tr.limit, "a run is bounded")

	tr.err = errors.New("boom")
	require.ErrorContains(t, NewCodeFixTrackWorker(tr).Work(context.Background(), &river.Job[CodeFixTrackArgs]{}), "code_fix_track")

	require.NoError(t, NewCodeFixTrackWorker(nil).Work(context.Background(), &river.Job[CodeFixTrackArgs]{}), "no tracker, nothing to do")
}

func TestCodeFixTrackRunsOnTheClaimsLane(t *testing.T) {
	require.Equal(t, queueClaims, queueOfKind()[CodeFixTrackArgs{}.Kind()])
	_, ok := queueWorkerCounts[queueClaims]
	require.True(t, ok, "the lane has an explicit worker count")
}
