package worklimit

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRunWithoutLatestStartWaitsUnbounded(t *testing.T) {
	require.True(t, LatestStart(t.Context()).IsZero())
}

func TestRunStopsWaitingAtLatestStartAsDeferral(t *testing.T) {
	c, _ := testController(t)
	_, release, err := c.acquire(t.Context(), Sync)
	require.NoError(t, err)
	defer release()

	// The outer deadline keeps a Run that ignores the bound from hanging the
	// suite; the elapsed check tells that apart from the bound firing.
	outer, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	ctx := WithLatestStart(outer, start.Add(50*time.Millisecond))
	err = c.Run(ctx, Graph, func(context.Context) error {
		t.Fatal("must not start after the admission window")
		return nil
	})
	require.ErrorIs(t, err, ErrDeferred)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), time.Second, "Run must stop at the latest start, not at the context deadline")
	requireLiveWaiters(t, c, Graph, 0)
}

// While the bounded graph ticket waits it keeps its place: a light job that
// arrives later is refused until the graph phase has run.
func TestBoundedGraphWaitKeepsItsPlaceInLine(t *testing.T) {
	c, _ := testController(t)
	_, release, err := c.acquire(t.Context(), Sync)
	require.NoError(t, err)

	ctx := WithLatestStart(t.Context(), time.Now().Add(time.Minute))
	ran := make(chan struct{})
	done := runWaitingWork(c, ctx, Graph, func(context.Context) error {
		close(ran)
		return nil
	})
	requireLiveWaiters(t, c, Graph, 1)
	for range 3 {
		_, _, err = c.acquire(t.Context(), Enrich)
		require.ErrorIs(t, err, ErrDeferred, "a later light job must not overtake the waiting graph phase")
		time.Sleep(10 * time.Millisecond)
		requireLiveWaiters(t, c, Graph, 1)
	}
	release()
	require.NoError(t, <-done)
	<-ran
	require.NoError(t, c.Run(t.Context(), Enrich, func(context.Context) error { return nil }))
}
