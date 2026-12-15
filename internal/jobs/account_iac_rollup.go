package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// accountIaCRollupInterval is a third of asset.RollupMaxAge: the rollup stays
// readable through two failed runs, and an account claim's check reads it hourly.
const accountIaCRollupInterval = time.Hour

const (
	// queueRollup is the rollup's own lane: a run may take up to its 30-minute
	// timeout, and on the claims lane it would hold up the recheck that reads it.
	queueRollup = "rollup"
	// rollupWorkers: one estate aggregation at a time.
	rollupWorkers = 1
)

// AccountIaCRollupArgs recomputes how each account's resources split across the
// repos that declare them, for the account claim recheck and the suggestions.
type AccountIaCRollupArgs struct{}

func (AccountIaCRollupArgs) Kind() string { return "account_iac_rollup" }

// InsertOpts: a periodic singleton on its own lane, scheduled ahead of the
// recheck that reads its rows. MaxAttempts 2: the next hourly tick is the real retry.
func (AccountIaCRollupArgs) InsertOpts() river.InsertOpts {
	return periodicSingletonOpts(queueRollup, 2)
}

// IaCRollupRefresher recomputes the rollup. *asset.Service implements it.
type IaCRollupRefresher interface {
	RefreshAccountIaCRollup(ctx context.Context) (asset.RollupStats, error)
}

// AccountIaCRollupWorker runs one estate aggregation and stores its result. A
// failed run writes nothing: readers stop trusting the previous rows once they
// are older than asset.RollupMaxAge, so a failure turns checks to unknown, never
// leaves stale ones looking current.
type AccountIaCRollupWorker struct {
	river.WorkerDefaults[AccountIaCRollupArgs]
	rollup IaCRollupRefresher
}

func (w *AccountIaCRollupWorker) Timeout(_ *river.Job[AccountIaCRollupArgs]) time.Duration {
	return 30 * time.Minute
}

func (w *AccountIaCRollupWorker) Work(ctx context.Context, _ *river.Job[AccountIaCRollupArgs]) error {
	if w.rollup == nil {
		return nil
	}
	stats, err := w.rollup.RefreshAccountIaCRollup(ctx)
	if err != nil {
		return fmt.Errorf("account_iac_rollup: %w", err)
	}
	log.FromContext(ctx).Info().Int("accounts", stats.Accounts).Int("rows", stats.Rows).Msg("account IaC rollup refreshed")
	return nil
}
