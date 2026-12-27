package enrichwork

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Every priority belongs to exactly one lane, the ranges meet without a gap,
// and a row is woken on the lane that pages it.
func TestLaneOfPriority(t *testing.T) {
	for _, tc := range []struct {
		priority int
		lane     Lane
		kind     string
		queue    string
	}{
		{1, FreshLane, "enrich_batch", QueueFresh},
		{2, FreshLane, "enrich_batch", QueueFresh},
		{RescorePriority, RescoreLane, "reenrich_batch", QueueRescore},
		{4, RescoreLane, "reenrich_batch", QueueRescore},
	} {
		lane := laneOf(tc.priority)
		assert.Equal(t, tc.lane, lane, "priority %d", tc.priority)
		lowest, highest := lane.priorities()
		assert.True(t, int(lowest) <= tc.priority && tc.priority <= int(highest), "priority %d is paged by its lane", tc.priority)
		wake := lane.wakeup(7, tc.priority)
		assert.Equal(t, tc.kind, wake.Args.Kind())
		assert.Equal(t, tc.queue, wake.Args.(BatchArgs).InsertOpts().Queue)
		assert.Equal(t, tc.priority, wake.InsertOpts.Priority)
		shard, woken := wake.Args.(BatchArgs).batch()
		assert.Equal(t, int16(7), shard)
		assert.Equal(t, lane, woken)
	}
	_, freshTop := FreshLane.priorities()
	waveBottom, _ := RescoreLane.priorities()
	assert.Equal(t, freshTop+1, waveBottom, "the lanes meet with no priority left unpaged")
}
