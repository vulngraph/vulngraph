package main

import (
	"testing"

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

func TestWorkerLanesDefaultToAll(t *testing.T) {
	lanes, err := workerLanes(t.Context(), func(string) string { return "" })
	require.NoError(t, err)
	require.Equal(t, jobs.Lanes{}, lanes)
	require.True(t, lanes.Electable())
	require.Equal(t, "all", lanes.Setting())
}
