package obs

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
)

func TestChangeLatencyAndProbeOutcomes(t *testing.T) {
	m := New()
	m.ObserveChangeLatency(ChangeStageScored, ChangeOriginCloudTrail, 900)
	m.ObserveChangeLatency(ChangeStageScored, ChangeOriginSync, 300)
	m.ObserveChangeLatency(ChangeStageRecorded, ChangeOriginCloudTrail, 600)
	m.ObserveChangeLatency(ChangeStageGraphVisible, ChangeOriginWebhook, 120)
	m.ObserveChangeProbe(ChangeProbeUnread, 2)
	m.ObserveChangeProbe(ChangeProbeQuiet, 0)
	require.Equal(t, 4, testutil.CollectAndCount(m.change.latency), "one series per stage and origin")
	require.Equal(t, float64(2), testutil.ToFloat64(m.change.probes.WithLabelValues(ChangeProbeUnread)))
	require.Equal(t, 1, testutil.CollectAndCount(m.change.probes), "a zero count publishes no series")

	var none *Metrics
	none.ObserveChangeLatency(ChangeStageScored, ChangeOriginSync, 1)
	none.ObserveChangeProbe(ChangeProbeChanged, 1)
}
