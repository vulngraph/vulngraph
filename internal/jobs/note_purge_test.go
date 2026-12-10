package jobs

import (
	"context"
	"errors"
	"testing"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"
)

type fakeNotePurger struct {
	calls int
	err   error
}

func (f *fakeNotePurger) PurgeExpired(context.Context) (int64, error) {
	f.calls++
	return 3, f.err
}

func TestNotePurgeWorker_PurgesAndReportsFailure(t *testing.T) {
	job := &river.Job[NotePurgeArgs]{}
	p := &fakeNotePurger{}
	require.NoError(t, (&NotePurgeWorker{notes: p}).Work(context.Background(), job))
	require.Equal(t, 1, p.calls)

	p.err = errors.New("pg down")
	require.Error(t, (&NotePurgeWorker{notes: p}).Work(context.Background(), job), "a failed purge is retried, not swallowed")

	require.NoError(t, (&NotePurgeWorker{}).Work(context.Background(), job), "unwired is a no-op")
}
