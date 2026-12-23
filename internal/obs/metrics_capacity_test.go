package obs

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

func TestCapacityMetricsOmitUnknownMemoryAndExposeBlockedState(t *testing.T) {
	s := worklimit.Status{State: "unknown", MemoryUsedBytes: 1234}
	m := New()
	m.RegisterWorkerCapacity(func() worklimit.Status { return s })
	require.Zero(t, testutil.CollectAndCount(m.Registry(), "graph_worker_capacity_bytes"))
	require.Equal(t, 6, testutil.CollectAndCount(m.Registry(), "graph_worker_capacity_state"), "one series per state, busy included")
	s.State = "capacity_blocked"
	s.Deferred = 3
	s.RequiredFreeBytes = 1024
	require.Equal(t, 3, testutil.CollectAndCount(m.Registry(), "graph_worker_capacity_bytes"))
	families, err := m.Registry().Gather()
	require.NoError(t, err)
	found := false
	for _, f := range families {
		if f.GetName() != "graph_worker_capacity_state" {
			continue
		}
		for _, metric := range f.Metric {
			if metric.Label[0].GetValue() == "capacity_blocked" {
				require.Equal(t, 1., metric.GetGauge().GetValue())
				found = true
			}
		}
	}
	require.True(t, found)
}
