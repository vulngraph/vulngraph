package compliance

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The reads overlap: each waits for the other to start, which only returns
// when they run at once.
func TestReadConcurrently_ReadsOverlap(t *testing.T) {
	a, b := make(chan struct{}), make(chan struct{})
	wait := func(started, other chan struct{}) func(context.Context) error {
		return func(ctx context.Context) error {
			close(started)
			select {
			case <-other:
				return nil
			case <-time.After(5 * time.Second):
				return errors.New("reads ran one after another")
			}
		}
	}
	require.NoError(t, readConcurrently(context.Background(), wait(a, b), wait(b, a)))
}

// One failed read fails the call and cancels the others; a panicking read is
// an error, not a crash.
func TestReadConcurrently_FailuresFailTheCall(t *testing.T) {
	boom := errors.New("clickhouse down")
	blocked := func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}
	err := readConcurrently(context.Background(), func(context.Context) error { return boom }, blocked)
	require.ErrorIs(t, err, boom)

	err = readConcurrently(context.Background(), func(context.Context) error { panic("bad row") }, blocked)
	require.ErrorContains(t, err, "read panicked: bad row")

	require.NoError(t, readConcurrently(context.Background()))
}
