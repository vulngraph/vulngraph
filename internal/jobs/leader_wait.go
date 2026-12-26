package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// riverLeaderPresent asks whether some client holds River's leadership now.
// river_leader holds at most one row, deleted on resignation.
const riverLeaderPresent = `SELECT EXISTS (SELECT 1 FROM river_leader WHERE expires_at > now())`

const (
	// leaderWaitTimeout covers a control process booting at the same time:
	// it waits for migrations and may rebuild the graph inline (2-4 minutes)
	// before its client starts and wins the election.
	leaderWaitTimeout  = 10 * time.Minute
	leaderPollInterval = 5 * time.Second
)

// leaderReader is the one query WaitForRiverLeader runs.
type leaderReader interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// WaitForRiverLeader refuses to start a process that cannot lead River when no
// other process does. A process whose GRAPH_LANES leave out the control lanes
// runs no periodic jobs, rescuer or cleaner; alone, it would consume its lanes
// while nothing ever enqueued their sweeps. An electable process returns at once.
func WaitForRiverLeader(ctx context.Context, db leaderReader, lanes Lanes) error {
	return waitForRiverLeader(ctx, db, lanes, leaderWaitTimeout, leaderPollInterval)
}

func waitForRiverLeader(ctx context.Context, db leaderReader, lanes Lanes, timeout, interval time.Duration) error {
	if lanes.Electable() {
		return nil
	}
	deadline := time.Now().Add(timeout)
	logged := false
	for {
		var present bool
		if err := db.QueryRow(ctx, riverLeaderPresent).Scan(&present); err != nil {
			return fmt.Errorf("WaitForRiverLeader: %w", err)
		}
		if present {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("WaitForRiverLeader: GRAPH_LANES=%q leaves out the control lanes, so this process "+
				"cannot lead River, and no River leader appeared within %s: nothing would enqueue periodic jobs "+
				"or rescue stuck ones. Run one worker whose GRAPH_LANES include control, or leave it unset",
				lanes.Setting(), timeout)
		}
		if !logged {
			log.FromContext(ctx).Info().Str("lanes", lanes.Setting()).
				Msg("worker: waiting for a River leader (a worker running the control lanes)")
			logged = true
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("WaitForRiverLeader: %w", ctx.Err())
		case <-time.After(interval):
		}
	}
}
