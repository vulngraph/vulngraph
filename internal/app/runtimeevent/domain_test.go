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
