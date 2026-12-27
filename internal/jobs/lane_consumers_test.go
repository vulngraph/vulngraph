package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeQueueRecords struct {
	queue *rivertype.Queue
	err   error
}

func (f fakeQueueRecords) QueueGet(context.Context, string) (*rivertype.Queue, error) {
	return f.queue, f.err
}

// A queue counts as consumed only when a process reported it recently; a
// failed read is unknown, never unconsumed.
func TestReadLaneConsumption(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		records queueRecords
		want    laneConsumption
	}{
		"reported just now":           {fakeQueueRecords{queue: &rivertype.Queue{UpdatedAt: now.Add(-time.Minute)}}, laneConsumed},
		"reported within the window":  {fakeQueueRecords{queue: &rivertype.Queue{UpdatedAt: now.Add(-laneConsumerWindow)}}, laneConsumed},
		"last report past the window": {fakeQueueRecords{queue: &rivertype.Queue{UpdatedAt: now.Add(-laneConsumerWindow - time.Second)}}, laneUnconsumed},
		"never reported":              {fakeQueueRecords{err: rivertype.ErrNotFound}, laneUnconsumed},
		"read failed":                 {fakeQueueRecords{err: errors.New("connection refused")}, laneConsumptionUnknown},
		"no client":                   {nil, laneConsumptionUnknown},
	} {
		assert.Equal(t, tc.want, readLaneConsumption(t.Context(), tc.records, queueReenrichBulk, now), name)
	}
}

// With no process consuming reenrich_bulk, a corpus round over a full backlog
// waits for one: it admits nothing and spends no skip, so a split deployment
// that has not added the lane yet never abandons the pass. A consumed lane at
// the same depth is saturation and spends a skip; an unknown read behaves as
// before.
func TestReenrichWorker_UnconsumedWaveLaneWaitsWithoutSpendingASkip(t *testing.T) {
	for name, tc := range map[string]struct {
		lane  laneConsumption
		skips int
	}{
		"unconsumed": {laneUnconsumed, 2},
		"consumed":   {laneConsumed, 3},
		"unknown":    {laneConsumptionUnknown, 3},
	} {
		t.Run(name, func(t *testing.T) {
			deep := &fakePending{depth: reenrichQueueCeiling}
			w := batchWorker(&limitPager{ids: []string{"f-1"}}, deep)
			w.waveLane = func(context.Context) laneConsumption { return tc.lane }
			args := corpusRound("")
			args.Skips = 2
			next, err := w.round(batchCtx(t), args)
			require.NoError(t, err)
			require.Empty(t, deep.ids, "a full backlog admits nothing")
			require.Equal(t, args.Round, next.Round)
			require.Equal(t, tc.skips, next.Skips)
		})
	}
}
