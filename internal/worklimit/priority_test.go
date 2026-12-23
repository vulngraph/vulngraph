package worklimit

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A graph build with nothing to serve is admitted before waiting Bulk phases;
// a Graph ticket without priority keeps its place behind them.
func TestAdmissionPriorityGraphPassesWaitingBulk(t *testing.T) {
	tests := []struct {
		name     string
		priority bool
		want     []Class
	}{
		{"empty graph goes first", true, []Class{Graph, Bulk}},
		{"populated graph keeps its place", false, []Class{Bulk, Graph}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := testController(t)
			_, release, err := c.acquire(t.Context(), Sync)
			require.NoError(t, err)
			started := make(chan Class, 2)

			bulk := waitingWork(c, t.Context(), Bulk, started)
			requireLiveWaiters(t, c, Bulk, 1)
			graphCtx := t.Context()
			if tt.priority {
				graphCtx = WithAdmissionPriority(graphCtx)
			}
			graph := waitingWork(c, graphCtx, Graph, started)
			requireLiveWaiters(t, c, Graph, 1)

			release()
			require.NoError(t, <-bulk)
			require.NoError(t, <-graph)
			require.Equal(t, tt.want, []Class{<-started, <-started})
		})
	}
}

// Priority passes Bulk only: work queued before the first Bulk phase still
// runs first, and running work is never preempted.
func TestAdmissionPriorityKeepsEarlierNonBulkWork(t *testing.T) {
	c, _ := testController(t)
	_, release, err := c.acquire(t.Context(), Sync)
	require.NoError(t, err)
	started := make(chan Class, 3)

	correlate := waitingWork(c, t.Context(), Correlate, started)
	requireLiveWaiters(t, c, Correlate, 1)
	bulk := waitingWork(c, t.Context(), Bulk, started)
	requireLiveWaiters(t, c, Bulk, 1)
	graph := waitingWork(c, WithAdmissionPriority(t.Context()), Graph, started)
	requireLiveWaiters(t, c, Graph, 1)

	release()
	for _, done := range []<-chan error{correlate, bulk, graph} {
		require.NoError(t, <-done)
	}
	require.Equal(t, []Class{Correlate, Graph, Bulk}, []Class{<-started, <-started, <-started})
}

func TestAdmissionPriorityDoesNotPreemptRunningBulk(t *testing.T) {
	c, _ := testController(t)
	_, release, err := c.acquire(t.Context(), Bulk)
	require.NoError(t, err)
	defer release()

	ctx := WithLatestStart(WithAdmissionPriority(t.Context()), time.Now().Add(50*time.Millisecond))
	err = c.Run(ctx, Graph, func(context.Context) error {
		t.Fatal("must not start while a Bulk phase is running")
		return nil
	})
	require.ErrorIs(t, err, ErrDeferred)
}
