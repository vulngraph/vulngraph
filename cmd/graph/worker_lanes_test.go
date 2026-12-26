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
