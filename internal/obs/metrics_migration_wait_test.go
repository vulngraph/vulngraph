package obs

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
)

func TestMigrationWaitGaugeFollowsTheWait(t *testing.T) {
	waiting := true
	m := New()
	m.RegisterMigrationWait(func() bool { return waiting })

	value := func() float64 {
		families, err := m.Registry().Gather()
		require.NoError(t, err)
		for _, f := range families {
			if f.GetName() == "graph_worker_waiting_for_migrations" {
				return f.Metric[0].GetGauge().GetValue()
			}
		}
		t.Fatal("graph_worker_waiting_for_migrations is not exported")
		return -1
	}
	require.Equal(t, 1., value())
	waiting = false
	require.Equal(t, 0., value(), "a finished wait must read 0, not stay stuck at 1")
	require.Equal(t, 1, testutil.CollectAndCount(m.Registry(), "graph_worker_waiting_for_migrations"))
}
