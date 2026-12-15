package jobs

import (
	"context"
	"errors"
	"testing"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type fakeRollup struct {
	stats asset.RollupStats
	err   error
	runs  int
}

func (f *fakeRollup) RefreshAccountIaCRollup(context.Context) (asset.RollupStats, error) {
	f.runs++
	return f.stats, f.err
}

func TestAccountIaCRollupWorker(t *testing.T) {
	run := func(w *AccountIaCRollupWorker) error {
		return w.Work(context.Background(), &river.Job[AccountIaCRollupArgs]{})
	}
	ok := &fakeRollup{stats: asset.RollupStats{Accounts: 2, Rows: 5}}
	require.NoError(t, run(&AccountIaCRollupWorker{rollup: ok}))
	require.Equal(t, 1, ok.runs)

	boom := &fakeRollup{err: errors.New("clickhouse down")}
	require.ErrorIs(t, run(&AccountIaCRollupWorker{rollup: boom}), boom.err, "a failed run fails the job, so it retries and the rows age out")
	require.NoError(t, run(&AccountIaCRollupWorker{}), "unwired is a no-op")
}

func TestAccountIaCRollupIsRoutedAndPaced(t *testing.T) {
	require.Equal(t, queueRollup, AccountIaCRollupArgs{}.InsertOpts().Queue)
	require.NotEqual(t, queueClaims, queueRollup, "a long rollup must not hold up the recheck")
	require.Equal(t, "account_iac_rollup", AccountIaCRollupArgs{}.Kind())
	require.Equal(t, rollupWorkers, queueWorkerCounts[queueRollup])
	require.LessOrEqual(t, 3*accountIaCRollupInterval, asset.RollupMaxAge, "the rollup stays readable through two failed runs")
}
