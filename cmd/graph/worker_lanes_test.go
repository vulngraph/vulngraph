package main

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/jobs"
)

// A bad GRAPH_LANES stops the worker before it waits for migrations or
// touches a datastore.
func TestWorkerRefusesUnknownLanes(t *testing.T) {
	getenv := func(key string) string {
		if key == "GRAPH_LANES" {
			return "sync,bogus"
		}
		return ""
	}
	err := worker(t.Context(), getenv)
	require.ErrorIs(t, err, jobs.ErrInvalidLanes)
}

// A bad GRAPH_RESPOND_WORKERS stops the worker before it touches a datastore.
func TestWorkerRefusesInvalidRespondWorkers(t *testing.T) {
	for _, bad := range []string{"0", "17", "abc"} {
		getenv := func(key string) string {
			if key == "GRAPH_RESPOND_WORKERS" {
				return bad
			}
			return ""
		}
		err := worker(t.Context(), getenv)
		require.ErrorIs(t, err, jobs.ErrInvalidRespondWorkers, bad)
	}
}

// A bad REENRICH_FINDINGS_PER_MINUTE or _MAX stops the worker before it
// touches a datastore, rather than running the logic re-score pass at a budget
// nobody set.
func TestWorkerRefusesInvalidReenrichRate(t *testing.T) {
	for _, bad := range []map[string]string{
		{"REENRICH_FINDINGS_PER_MINUTE": "0"},
		{"REENRICH_FINDINGS_PER_MINUTE": "1501"},
		{"REENRICH_FINDINGS_PER_MINUTE": "fast"},
		{"REENRICH_FINDINGS_PER_MINUTE_MAX": "-5"},
		{"REENRICH_FINDINGS_PER_MINUTE": "400", "REENRICH_FINDINGS_PER_MINUTE_MAX": "300"},
	} {
		err := worker(t.Context(), func(key string) string { return bad[key] })
		require.ErrorIs(t, err, jobs.ErrInvalidReenrichRate, bad)
	}
	floor, ceiling, err := workerReenrichRates(func(string) string { return "" })
	require.NoError(t, err)
	require.Equal(t, jobs.DefaultReenrichPerMinute, floor, "unset is the default floor")
	require.Equal(t, jobs.DefaultReenrichMaxPerMinute, ceiling, "unset is the default ceiling")
}

func TestWorkerLanesDefaultToAll(t *testing.T) {
	lanes, err := workerLanes(t.Context(), func(string) string { return "" })
	require.NoError(t, err)
	require.Equal(t, jobs.Lanes{}, lanes)
	require.True(t, lanes.Electable())
	require.Equal(t, "all", lanes.Setting())
}

// The sync pool takes the advisory refreshes with its preset, and the re-score
// wave is a lane of its own that no enrich worker takes.
func TestWorkerLanesPlaceTheBulkLanes(t *testing.T) {
	for setting, want := range map[string][]string{
		"sync":               {"advisories", "sync"},
		"enrich":             {"enrich"},
		"reenrich_bulk":      {"reenrich_bulk"},
		"sync,reenrich_bulk": {"advisories", "reenrich_bulk", "sync"},
	} {
		lanes, err := workerLanes(t.Context(), func(key string) string {
			if key == "GRAPH_LANES" {
				return setting
			}
			return ""
		})
		require.NoError(t, err, setting)
		require.Equal(t, want, lanes.Queues(), setting)
		require.False(t, lanes.Electable(), setting)
	}
}

// A process that cannot lead River boots straight through with no leader and
// no reachable database: an engine task that waited for a leader here kept
// its graph RPC and liveness route closed, and exited after ten minutes.
func TestNonLeaderBootsWithoutALeader(t *testing.T) {
	lanes, err := jobs.ParseLanes("engine")
	require.NoError(t, err)
	pool, err := pgxpool.New(t.Context(), "postgres://placeholder:placeholder@127.0.0.1:1/placeholder?connect_timeout=1")
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		startControlWork(ctx, nil, pool, nil, nil, lanes)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("startControlWork blocked a non-leader process")
	}
}
