package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

// laneConsumerWindow is how recently a process must have reported a queue for
// the queue to count as consumed. Every River producer records its queue in
// river_queue when it starts and re-stamps it every QueueReportInterval (ten
// minutes by default), so a live consumer is never older than that; the rest
// is slack for a slow report.
const laneConsumerWindow = 30 * time.Minute

// laneConsumption is what River's queue records say about one queue.
type laneConsumption int

const (
	laneConsumptionUnknown laneConsumption = iota // the record could not be read
	laneConsumed
	laneUnconsumed // no process has reported the queue within laneConsumerWindow
)

// queueRecords is the River client's queue read.
type queueRecords interface {
	QueueGet(ctx context.Context, name string) (*rivertype.Queue, error)
}

// readLaneConsumption reads whether any process consumes queue. A failed read
// is unknown, never unconsumed: callers keep their usual behaviour then.
func readLaneConsumption(ctx context.Context, records queueRecords, queue string, now time.Time) laneConsumption {
	if records == nil {
		return laneConsumptionUnknown
	}
	q, err := records.QueueGet(ctx, queue)
	switch {
	case errors.Is(err, rivertype.ErrNotFound):
		return laneUnconsumed
	case err != nil || q == nil:
		return laneConsumptionUnknown
	case now.Sub(q.UpdatedAt) > laneConsumerWindow:
		return laneUnconsumed
	}
	return laneConsumed
}

// riverQueueRecords is the context's River client, or nil without one.
func riverQueueRecords(ctx context.Context) queueRecords {
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return nil
	}
	return client
}
