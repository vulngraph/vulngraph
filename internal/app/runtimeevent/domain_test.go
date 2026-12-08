package runtimeevent

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEvent_SlotsAreStableAndBounded(t *testing.T) {
	seen := map[uint8]bool{}
	for i := range 5000 {
		ev := Event{Source: SourceFalco, Rule: fmt.Sprintf("rule-%d", i)}
		require.Less(t, ev.RuleSlot(), uint8(RuleSlots))
		require.Less(t, ev.Slot(), uint8(SlotsPerHour))
		require.Equal(t, ev.RuleSlot(), Event{Rule: ev.Rule, Pod: "other"}.RuleSlot(), "the rule slot depends on the rule alone")
		seen[ev.RuleSlot()] = true
	}
	require.Len(t, seen, RuleSlots, "invented rule names spread over every rule slot and no further")
}

func TestStorageBound(t *testing.T) {
	require.Equal(t, 256, RuleSlots*SlotsPerHour)
	require.Equal(t, 7*24, int(Retention.Hours()))
}

func TestSeverityRank(t *testing.T) {
	for want, level := range severityLevels {
		require.Equal(t, len(severityLevels)-want, SeverityRank(level), level)
	}
	require.Equal(t, 8, SeverityRank("emergency"))
	require.Equal(t, 1, SeverityRank("debug"))
	for _, unknown := range []string{"", "Critical", "info", "bogus", " warning"} {
		require.Equal(t, 0, SeverityRank(unknown), "unknown ranks after every known level: %q", unknown)
	}
	require.Less(t, SeverityRank(""), SeverityRank("debug"))
}

func TestSeverityRankSQLMatchesSeverityRank(t *testing.T) {
	for _, level := range severityLevels {
		require.Contains(t, severityRankSQL, fmt.Sprintf("severity = '%s', %d", level, SeverityRank(level)), level)
	}
	require.Contains(t, severityRankSQL, ", 0))", "unknown ranks 0")
}
