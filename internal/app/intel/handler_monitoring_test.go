package intel

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// GET /api/intel/phishing says whether monitoring runs, as
// list_phishing_candidates does: with no domain monitored, total 0 is "not
// running", never "no phishing".
func TestCandidatesResponse_StatesMonitoring(t *testing.T) {
	off := NewCandidatesResponse(nil, 0).WithMonitoring(nil, false, "not monitored")
	require.False(t, off.Monitoring)
	require.Equal(t, NotMonitoringReason, off.MonitoringReason)

	on := NewCandidatesResponse(nil, 0).WithMonitoring([]MonitoredDomain{{}, {}}, true, "")
	require.True(t, on.Monitoring)
	require.Empty(t, on.MonitoringReason)

	b, err := json.Marshal(off)
	require.NoError(t, err)
	var wire map[string]any
	require.NoError(t, json.Unmarshal(b, &wire))
	require.Equal(t, false, wire["monitoring"])
	require.Equal(t, []any{}, wire["candidates"])
}
