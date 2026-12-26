package jobs

import (
	"context"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// LogQueueStats queries River's job table and logs pending/running/scheduled
// counts per queue. Call from a periodic goroutine to detect backlog buildup.
// It never fails the caller, but it never hides a failure either: a failed
// query logs the error and no counts, and an unreadable row is logged and
// skipped, with the counts marked partial, so a database error never shows
// as an idle queue.
func LogQueueStats(ctx context.Context, db rowQuerier) {
	logger := log.FromContext(ctx)
	rows, err := db.Query(ctx, `
		SELECT queue, state, count(*) AS n
		FROM river_job
		WHERE state IN ('available', 'running', 'scheduled', 'retryable')
		GROUP BY queue, state
		ORDER BY queue, state
	`)
	if err != nil {
		logger.Warn().Err(err).Msg("river queue stats: query failed; no counts this round")
		return
	}
	defer rows.Close()

	type qstat struct {
		Queue string `json:"queue"`
		State string `json:"state"`
		N     int    `json:"n"`
	}
	var stats []qstat
	skipped := 0
	for rows.Next() {
		var s qstat
		if err := rows.Scan(&s.Queue, &s.State, &s.N); err != nil {
			skipped++
			logger.Warn().Err(err).Msg("river queue stats: unreadable row skipped")
			continue
		}
		stats = append(stats, s)
	}
	if err := rows.Err(); err != nil {
		logger.Warn().Err(err).Msg("river queue stats: row iteration failed; no counts this round")
		return
	}
	if len(stats) == 0 && skipped == 0 {
		return
	}
	logger.Info().Any("queues", stats).Bool("partial", skipped > 0).Msg("river queue stats")
}
