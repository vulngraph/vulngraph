package enrichwork

import (
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

// Lane is the batch lane a pending row is worked on, decided by the priority
// it was admitted at. Change-driven work (fresh changes, the drift sweep, an
// urgent known-exploited re-score) is FreshLane, on the enrich queue; a
// re-score or backfill wave (RescorePriority and below) is RescoreLane, on its
// own queue, so the wave runs on its own workers and never takes an enrich
// slot. A row re-admitted more urgently moves to the more urgent lane, since
// the pending row keeps its most urgent priority.
type Lane int

const (
	FreshLane Lane = iota
	RescoreLane
)

// RescorePriority is the most urgent priority that is still a re-score wave.
// Producers choose a priority; the lane follows from it, so how a re-score is
// decided stays independent of where it runs.
const RescorePriority = 3

// Queue names of the two batch lanes. internal/jobs routes and sizes them.
const (
	QueueFresh   = "enrich"
	QueueRescore = "reenrich_bulk"
)

// laneOf is the lane a row admitted at priority is worked on.
func laneOf(priority int) Lane {
	if priority >= RescorePriority {
		return RescoreLane
	}
	return FreshLane
}

// priorities is the inclusive priority range a lane pages.
func (l Lane) priorities() (lowest, highest int16) {
	if l == RescoreLane {
		return RescorePriority, 4
	}
	return 1, RescorePriority - 1
}

// wakeup is the batch job that works shard's rows on this lane.
func (l Lane) wakeup(shard int16, priority int) river.InsertManyParams {
	opts := &river.InsertOpts{Priority: priority}
	if l == RescoreLane {
		return river.InsertManyParams{Args: RescoreBatchArgs{Shard: shard}, InsertOpts: opts}
	}
	return river.InsertManyParams{Args: EnrichBatchArgs{Shard: shard}, InsertOpts: opts}
}

// BatchArgs is a batch job's arguments: the shard it works and on which lane.
type BatchArgs interface {
	river.JobArgs
	river.JobArgsWithInsertOpts
	batch() (shard int16, lane Lane)
}

// EnrichBatchArgs works a shard's change-driven rows (FreshLane).
type EnrichBatchArgs struct {
	Shard int16 `json:"shard"`
}

func (EnrichBatchArgs) Kind() string                      { return "enrich_batch" }
func (EnrichBatchArgs) InsertOpts() river.InsertOpts      { return batchInsertOpts(QueueFresh) }
func (a EnrichBatchArgs) batch() (shard int16, lane Lane) { return a.Shard, FreshLane }

// RescoreBatchArgs works a shard's re-score wave rows (RescoreLane).
type RescoreBatchArgs struct {
	Shard int16 `json:"shard"`
}

func (RescoreBatchArgs) Kind() string                      { return "reenrich_batch" }
func (RescoreBatchArgs) InsertOpts() river.InsertOpts      { return batchInsertOpts(QueueRescore) }
func (a RescoreBatchArgs) batch() (shard int16, lane Lane) { return a.Shard, RescoreLane }

func batchInsertOpts(queue string) river.InsertOpts {
	return river.InsertOpts{Queue: queue, MaxAttempts: 3, UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: []rivertype.JobState{
		rivertype.JobStateAvailable, rivertype.JobStatePending, rivertype.JobStateRunning, rivertype.JobStateRetryable, rivertype.JobStateScheduled,
	}}}
}
