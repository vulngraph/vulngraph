package obs

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The stale-logic gauge is a measurement only after a count: absent before
// the first one and after a failed one, never 0, which would read as a
// finished pass.
func TestStaleLogicUnknownIsAbsentNotZero(t *testing.T) {
	m := New()
	_, present := gatheredValues(t, m)["graph_enrich_stale_logic_findings"]
	require.False(t, present, "no count yet is unknown")

	m.ObserveStaleLogic(4_200, true)
	m.ObserveReenrichAdmitted(1_150)
	m.ObserveReenrichAdmitted(0)
	got := gatheredValues(t, m)
	require.Equal(t, 4_200.0, got["graph_enrich_stale_logic_findings"])
	require.Equal(t, 1_150.0, got["graph_reenrich_admitted_total"])

	m.ObserveStaleLogic(0, false)
	_, present = gatheredValues(t, m)["graph_enrich_stale_logic_findings"]
	require.False(t, present, "a failed count must not leave the last reading, or report zero, as current")

	var nilMetrics *Metrics
	nilMetrics.ObserveStaleLogic(1, true)
	nilMetrics.ObserveReenrichAdmitted(1)
}
