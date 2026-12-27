package enrichwork

import (
	"context"
	"fmt"

	"github.com/riverqueue/river"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// The per-lane decisions of Ack, FinishSlice and Wake, each under the shard
// lock their caller holds. A batch job judges only its own lane's rows: the
// other lane's rows in the shard are its own job's.

// laneDone reports whether lane has nothing left pending in shard, so its
// batch job is complete.
func laneDone(ctx context.Context, q *sqlcgen.Queries, shard int16, lane Lane) (bool, error) {
	left, err := lanePriority(ctx, q, shard, lane)
	if err != nil {
		return false, err
	}
	return left == 0, nil
}

// laneSuccessor is the wakeup a slice of lane leaves behind for the rows lane
// still has pending in shard, at the most urgent of their priorities; none
// when it has none.
func laneSuccessor(ctx context.Context, q *sqlcgen.Queries, shard int16, lane Lane) ([]river.InsertManyParams, error) {
	priority, err := lanePriority(ctx, q, shard, lane)
	if err != nil || priority == 0 {
		return nil, err
	}
	return []river.InsertManyParams{lane.wakeup(shard, int(priority))}, nil
}

// shardWakeups is a wakeup for every lane with rows pending in shard.
func shardWakeups(ctx context.Context, q *sqlcgen.Queries, shard int16) ([]river.InsertManyParams, error) {
	var out []river.InsertManyParams
	for _, lane := range []Lane{FreshLane, RescoreLane} {
		wake, err := laneSuccessor(ctx, q, shard, lane)
		if err != nil {
			return nil, err
		}
		out = append(out, wake...)
	}
	return out, nil
}

// lanePriority is the most urgent priority lane has pending in shard, or 0
// when it has nothing there.
func lanePriority(ctx context.Context, q *sqlcgen.Queries, shard int16, lane Lane) (int16, error) {
	lowest, highest := lane.priorities()
	priority, err := q.PendingEnrichmentLanePriority(ctx, sqlcgen.PendingEnrichmentLanePriorityParams{
		Shard: shard, MinPriority: lowest, MaxPriority: highest})
	if err != nil {
		return 0, fmt.Errorf("lane priority: %w", err)
	}
	return priority, nil
}
