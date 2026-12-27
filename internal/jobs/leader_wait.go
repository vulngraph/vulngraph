package jobs

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// riverLeaderPresent asks whether some client holds River's leadership now.
// river_leader holds at most one row, deleted on resignation.
const riverLeaderPresent = `SELECT EXISTS (SELECT 1 FROM river_leader WHERE expires_at > now())`

const (
	// leaderGrace covers a control process booting at the same time: it waits
	// for migrations and may rebuild the graph inline (2-4 minutes) before its
	// client starts and wins the election.
	leaderGrace = 10 * time.Minute
	// leaderReportEvery repeats the degraded report while no leader appears,
	// so it stays in the logs an operator reads.
	leaderReportEvery  = 5 * time.Minute
	leaderPollInterval = 5 * time.Second
)

// leaderReader is the one query WatchRiverLeader runs.
type leaderReader interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// WatchRiverLeader watches, on a process that cannot lead River, for one that
// does, until ctx ends. A process whose GRAPH_LANES leave out the control lanes
// runs no periodic jobs, rescuer or cleaner; with no leader anywhere nothing
// enqueues its lanes' sweeps or rescues their stuck jobs. Past leaderGrace it
// reports the process degraded, and again every leaderReportEvery, but never
// stops it: an engine without a leader still serves graph reads, and a lane
// still drains what was queued. An electable process returns at once.
func WatchRiverLeader(ctx context.Context, db leaderReader, lanes Lanes) {
	if lanes.Electable() {
		return
	}
	watchRiverLeader(ctx, db, &leaderWatch{lanes: lanes, grace: leaderGrace, every: leaderReportEvery}, leaderPollInterval)
}

func watchRiverLeader(ctx context.Context, db leaderReader, w *leaderWatch, interval time.Duration) {
	for {
		var present bool
		err := db.QueryRow(ctx, riverLeaderPresent).Scan(&present)
		if ctx.Err() != nil {
			return
		}
		w.observe(ctx, time.Now(), present, err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// leaderWatch is a non-electable process's view of the River leader.
type leaderWatch struct {
	lanes        Lanes
	grace, every time.Duration
	// missingSince is when the leader was first seen missing, zero while one
	// is present; reported is the last degraded report.
	missingSince, reported time.Time
}

// observe takes one poll of the leader table and reports whether the process
// is degraded: no leader seen for leaderGrace. An unreadable table is not a
// leader: whether one runs is unknown, and the grace runs on.
func (w *leaderWatch) observe(ctx context.Context, now time.Time, present bool, err error) bool {
	logger := log.FromContext(ctx).With().Str("lanes", w.lanes.Setting()).Logger()
	if err != nil {
		logger.Warn().Err(err).Msg("worker: the River leader table is unreadable; whether a leader runs is unknown")
		present = false
	}
	if present {
		if !w.reported.IsZero() {
			logger.Info().Dur("missing_for", now.Sub(w.missingSince)).Msg("worker: a River leader is back; no longer degraded")
		}
		w.missingSince, w.reported = time.Time{}, time.Time{}
		return false
	}
	if w.missingSince.IsZero() {
		w.missingSince = now
		logger.Info().Msg("worker: waiting for a River leader (a worker running the control lanes)")
	}
	missing := now.Sub(w.missingSince)
	if missing < w.grace {
		return false
	}
	if w.reported.IsZero() || now.Sub(w.reported) >= w.every {
		w.reported = now
		logger.Error().Dur("missing_for", missing).
			Msg("worker: degraded: no River leader, so nothing enqueues periodic jobs or rescues stuck ones; " +
				"this process keeps serving its lanes. Run one worker whose GRAPH_LANES include control, or leave it unset")
	}
	return true
}
