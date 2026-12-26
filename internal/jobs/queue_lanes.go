package jobs

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

// rowQuerier is the part of *pgxpool.Pool the queue readers use.
type rowQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// LaneStat is one River queue's work at one read.
type LaneStat struct {
	Queue     string
	Available int64
	Running   int64
	// OldestAvailable is how long the oldest available job has waited to be
	// picked up, on the database's clock; zero when none is available.
	OldestAvailable time.Duration
}

// laneStatsQuery is the per-queue available and running counts and the
// oldest available job, in one pass over the jobs not yet finalized.
const laneStatsQuery = `
	SELECT queue,
	       count(*) FILTER (WHERE state = 'available'),
	       count(*) FILTER (WHERE state = 'running'),
	       min(scheduled_at) FILTER (WHERE state = 'available'),
	       now()
	FROM river_job
	WHERE state IN ('available', 'running')
	GROUP BY queue`

// ReadLaneStats returns one LaneStat per lane, sorted by queue: every queue in
// queueWorkerCounts, plus any other queue holding work. A lane with no rows is
// a measured empty lane. Any query or row error returns no stats at all,
// because a lane missing from a partial read would otherwise read as empty.
func ReadLaneStats(ctx context.Context, db rowQuerier) ([]LaneStat, error) {
	rows, err := db.Query(ctx, laneStatsQuery)
	if err != nil {
		return nil, fmt.Errorf("ReadLaneStats: %w", err)
	}
	defer rows.Close()
	byQueue := make(map[string]LaneStat, len(queueWorkerCounts))
	for queue := range queueWorkerCounts {
		byQueue[queue] = LaneStat{Queue: queue}
	}
	for rows.Next() {
		var s LaneStat
		var oldest *time.Time
		var readAt time.Time
		if err := rows.Scan(&s.Queue, &s.Available, &s.Running, &oldest, &readAt); err != nil {
			return nil, fmt.Errorf("ReadLaneStats: scan: %w", err)
		}
		if oldest != nil {
			s.OldestAvailable = max(readAt.Sub(*oldest), 0)
		}
		byQueue[s.Queue] = s
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ReadLaneStats: rows: %w", err)
	}
	out := make([]LaneStat, 0, len(byQueue))
	for _, s := range byQueue {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Queue < out[j].Queue })
	return out, nil
}
