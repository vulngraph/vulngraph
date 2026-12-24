package obs

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
)

func TestChangeLatencyAndProbeOutcomes(t *testing.T) {
	m := New()
	m.ObserveChangeLatency(ChangeStageScored, 900)
	m.ObserveChangeLatency(ChangeStageRecorded, 600)
	m.ObserveChangeProbe(ChangeProbeUnread, 2)
	m.ObserveChangeProbe(ChangeProbeQuiet, 0)
	require.Equal(t, 2, testutil.CollectAndCount(m.change.latency))
	require.Equal(t, float64(2), testutil.ToFloat64(m.change.probes.WithLabelValues(ChangeProbeUnread)))
	require.Equal(t, 1, testutil.CollectAndCount(m.change.probes), "a zero count publishes no series")

	var none *Metrics
	none.ObserveChangeLatency(ChangeStageScored, 1)
	none.ObserveChangeProbe(ChangeProbeChanged, 1)
}
