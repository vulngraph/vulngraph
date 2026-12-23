package worklimit

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Admission is decided by tryAcquire, so these tests call it per ticket in a
// fixed order rather than race goroutines for the wakeup.

func tryTicket(c *Controller, class Class, priority bool, ticket *waitTicket) (func(), error) {
	ticket.priority = priority
	_, release, err := c.tryAcquire(context.Background(), class, ticket)
	return release, err
}

func TestAdmissionPriorityGraphPassesWaitingBulk(t *testing.T) {
	c, _ := testController(t)
	_, releaseSync, err := c.acquire(t.Context(), Sync)
	require.NoError(t, err)
	bulk, graph := &waitTicket{}, &waitTicket{}
	_, err = tryTicket(c, Bulk, false, bulk)
	require.ErrorIs(t, err, ErrDeferred)
	_, err = tryTicket(c, Graph, true, graph)
	require.ErrorIs(t, err, ErrDeferred)
	releaseSync()

	_, err = tryTicket(c, Bulk, false, bulk)
	require.ErrorIs(t, err, ErrDeferred, "Bulk yields to a waiting graph build with nothing to serve")
	release, err := tryTicket(c, Graph, true, graph)
	require.NoError(t, err)
	release()
	release, err = tryTicket(c, Bulk, false, bulk)
	require.NoError(t, err)
	release()
}

func TestAdmissionWithoutPriorityGraphKeepsItsPlaceBehindBulk(t *testing.T) {
	c, _ := testController(t)
	_, releaseSync, err := c.acquire(t.Context(), Sync)
	require.NoError(t, err)
	bulk, graph := &waitTicket{}, &waitTicket{}
	_, err = tryTicket(c, Bulk, false, bulk)
	require.ErrorIs(t, err, ErrDeferred)
	_, err = tryTicket(c, Graph, false, graph)
	require.ErrorIs(t, err, ErrDeferred)
	releaseSync()

	_, err = tryTicket(c, Graph, false, graph)
	require.ErrorIs(t, err, ErrDeferred, "a populated graph waits its turn")
	release, err := tryTicket(c, Bulk, false, bulk)
	require.NoError(t, err)
	release()
}

// Priority passes Bulk only: work queued before the first Bulk phase still
// runs first.
func TestAdmissionPriorityKeepsEarlierNonBulkWork(t *testing.T) {
	c, _ := testController(t)
	_, releaseSync, err := c.acquire(t.Context(), Sync)
	require.NoError(t, err)
	correlate, bulk, graph := &waitTicket{}, &waitTicket{}, &waitTicket{}
	_, err = tryTicket(c, Correlate, false, correlate)
	require.ErrorIs(t, err, ErrDeferred)
	_, err = tryTicket(c, Bulk, false, bulk)
	require.ErrorIs(t, err, ErrDeferred)
	_, err = tryTicket(c, Graph, true, graph)
	require.ErrorIs(t, err, ErrDeferred)
	releaseSync()

	_, err = tryTicket(c, Graph, true, graph)
	require.ErrorIs(t, err, ErrDeferred, "the Correlate phase queued first still goes first")
	release, err := tryTicket(c, Correlate, false, correlate)
	require.NoError(t, err)
	release()
	release, err = tryTicket(c, Graph, true, graph)
	require.NoError(t, err)
	release()
	release, err = tryTicket(c, Bulk, false, bulk)
	require.NoError(t, err)
	release()
}

// The flag reaches the ticket from the context, for the Graph class only.
func TestAdmissionPriorityFromContextOrdersWaitingWork(t *testing.T) {
	c, _ := testController(t)
	_, release, err := c.acquire(t.Context(), Sync)
	require.NoError(t, err)
	started := make(chan Class, 2)
	bulk := waitingWork(c, t.Context(), Bulk, started)
	requireLiveWaiters(t, c, Bulk, 1)
	graph := waitingWork(c, WithAdmissionPriority(t.Context()), Graph, started)
	requireLiveWaiters(t, c, Graph, 1)
	release()
	require.NoError(t, <-bulk)
	require.NoError(t, <-graph)
	require.Equal(t, []Class{Graph, Bulk}, []Class{<-started, <-started})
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

func TestCheckHeadroomRefusalIsNoHeadroom(t *testing.T) {
	c, sample := testController(t)
	err := c.CheckHeadroom(t.Context(), sample.MemoryLimit)
	require.ErrorIs(t, err, ErrDeferred)
	require.ErrorIs(t, err, ErrNoHeadroom)
	require.NotErrorIs(t, c.CheckHeadroom(t.Context(), 1<<20), ErrDeferred)
}
