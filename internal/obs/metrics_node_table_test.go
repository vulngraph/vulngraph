package obs

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
)

// Per-table row counts are absent until a build is published, then one series
// per node table.
func TestNodeTableRowsGauge(t *testing.T) {
	count := func(g GraphStats) int {
		m := New()
		m.RegisterSources(Sources{Graph: func() GraphStats { return g }})
		return testutil.CollectAndCount(m.Registry(), "graph_ladybug_node_table_rows")
	}
	require.Zero(t, count(GraphStats{}), "no published build: no series")
	require.Equal(t, 2, count(GraphStats{NodeTableRows: map[string]int64{"Asset": 5, "Package": 131073}}))
}
