package obs

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func gatheredValues(t *testing.T, m *Metrics) map[string]float64 {
	t.Helper()
	families, err := m.Registry().Gather()
	require.NoError(t, err)
	out := map[string]float64{}
	for _, f := range families {
		for _, metric := range f.GetMetric() {
			key := f.GetName()
			for _, l := range metric.GetLabel() {
				key += "{" + l.GetName() + "=" + l.GetValue() + "}"
			}
			if g := metric.GetGauge(); g != nil {
				out[key] = g.GetValue()
			}
			if c := metric.GetCounter(); c != nil {
				out[key] = c.GetValue()
			}
		}
	}
	return out
}

// No trustworthy reading exports nothing: a missing series is unknown, while
// a 0 would tell an autoscaler the queue is empty.
func TestEnrichPendingUnknownEmitsNothing(t *testing.T) {
	m := New()
	m.RegisterEnrichPending(func() (EnrichPendingStat, bool) { return EnrichPendingStat{}, false })
	got := gatheredValues(t, m)
	for _, name := range []string{"graph_enrich_pending_rows", "graph_enrich_pending_oldest_seconds"} {
		_, present := got[name]
		require.False(t, present, name)
	}
}

func TestEnrichPendingExportsTheReading(t *testing.T) {
	m := New()
	m.RegisterEnrichPending(func() (EnrichPendingStat, bool) {
		return EnrichPendingStat{Rows: 12, OldestSeconds: 90, Shards: []EnrichPendingShardStat{{Shard: 5, Rows: 12, OldestSeconds: 90}},
			RescoreRows: 4000, RescoreOldestSeconds: 7200}, true
	})
	m.ObserveMetricsPublishFailure("cloudwatch")
	got := gatheredValues(t, m)
	require.Equal(t, 12.0, got["graph_enrich_pending_rows"], "the enrich lane alone, not the wave")
	require.Equal(t, 4000.0, got["graph_reenrich_bulk_pending_rows"])
	require.Equal(t, 7200.0, got["graph_reenrich_bulk_pending_oldest_seconds"])
	require.Equal(t, 90.0, got["graph_enrich_pending_oldest_seconds"])
	require.Equal(t, 12.0, got["graph_enrich_pending_shard_rows{shard=5}"])
	require.Equal(t, 90.0, got["graph_enrich_pending_shard_oldest_seconds{shard=5}"])
	require.Equal(t, 1.0, got["graph_metrics_publish_failures_total{source=cloudwatch}"])

	var nilMetrics *Metrics
	nilMetrics.ObserveMetricsPublishFailure("cloudwatch")
}

// A measured empty backlog is exported as zeros, unlike an unknown one.
func TestEnrichPendingMeasuredEmptyIsZero(t *testing.T) {
	m := New()
	m.RegisterEnrichPending(func() (EnrichPendingStat, bool) { return EnrichPendingStat{}, true })
	got := gatheredValues(t, m)
	rows, present := got["graph_enrich_pending_rows"]
	require.True(t, present)
	require.Zero(t, rows)
}
