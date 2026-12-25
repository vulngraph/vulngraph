//go:build integration

package jobs

import (
	"context"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/forget"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

type capacityCollector struct {
	stubCollector
	calls atomic.Int64
}

type completeCapacityCollector struct{ stubCollector }

func (c completeCapacityCollector) Collect(ctx context.Context, config map[string]string) (collect.Result, error) {
	res, err := c.stubCollector.Collect(ctx, config)
	if err == nil {
		res.MarkComplete("2/github:repos", []string{"github_repo"}, len(res.Assets))
	}
	return res, err
}

type capacityForgetter struct{ run func() }

func (f capacityForgetter) Evaluate(context.Context, forget.Sweep) (int, error) {
	f.run()
	return 0, nil
}

func TestCapacityCancellationAfterSyncWritesDoesNotAdvanceSuccess(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	defer pool.Close()
	ch, err := db.NewCH(ctx, chDSN, 0)
	require.NoError(t, err)
	defer ch.Close()
	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)
	conns := connector.NewService(connector.NewPGRepo(pool), cipher)
	id := "capacity-tail-" + time.Now().Format("150405.000000000")
	conn, err := conns.Create(ctx, connector.TypeGitHub, id, map[string]string{"app_id": "1", "installation_id": "2", "private_key_pem": "k"}, "")
	require.NoError(t, err)
	defer func() { _, _ = pool.Exec(ctx, "DELETE FROM connectors WHERE id=$1", conn.ID) }()
	registry := collect.NewRegistry()
	registry.Register(connector.TypeGitHub, completeCapacityCollector{stubCollector{assetID: id}})
	assets := asset.NewService(asset.NewCHRepo(ch))
	worker := &SyncWorker{connectors: conns, registry: registry, assets: assets, findings: finding.NewService(finding.NewCHRepo(ch)), checks: checks.Default()}
	job := &river.Job[SyncConnectorArgs]{Args: SyncConnectorArgs{ConnectorID: conn.ID}}
	require.NoError(t, worker.Work(ctx, job))
	before, err := conns.Get(ctx, conn.ID)
	require.NoError(t, err)
	require.NotNil(t, before.LastSuccessAt)
	previous, err := assets.Get(ctx, id)
	require.NoError(t, err)
	var used atomic.Int64
	controller := worklimit.New(func() (worklimit.Sample, error) {
		return worklimit.Sample{At: time.Now(), MemoryKnown: true, MemoryLimit: 1000, MemoryUsed: used.Load()}, nil
	})
	controller.Refresh()
	canceled := false
	worker.forget = capacityForgetter{run: func() {
		// This callback is after mandatory writes, fingerprinting and scope
		// reconciliation. Cancel without returning an error from the dependency.
		canceled = true
		used.Store(950)
		controller.Refresh()
	}}
	mw := newCapacityMiddleware(controller)
	err = mw.Work(ctx, &rivertype.JobRow{Kind: job.Args.Kind()}, func(workCtx context.Context) error { return worker.Work(workCtx, job) })
	var snooze *river.JobSnoozeError
	require.ErrorAs(t, err, &snooze)
	require.True(t, canceled)
	after, err := conns.Get(ctx, conn.ID)
	require.NoError(t, err)
	// A deferral is not an outcome: the connector keeps what its last
	// finished sync recorded, neither a new success nor a connector error.
	require.Equal(t, before.SyncStatus, after.SyncStatus)
	require.Equal(t, before.SyncError, after.SyncError)
	require.Equal(t, before.LastSuccessAt, after.LastSuccessAt)
	require.Equal(t, before.LastSyncedAt, after.LastSyncedAt)
	current, err := assets.Get(ctx, id)
	require.NoError(t, err)
	require.True(t, current.LastSeen.After(previous.LastSeen), "committed observations remain; this is not rollback")
	used.Store(0)
	controller.Refresh()
	worker.forget = nil
	require.NoError(t, mw.Work(ctx, &rivertype.JobRow{Kind: job.Args.Kind()}, func(workCtx context.Context) error { return worker.Work(workCtx, job) }))
	recovered, err := conns.Get(ctx, conn.ID)
	require.NoError(t, err)
	require.Equal(t, connector.SyncOK, recovered.SyncStatus)
	require.True(t, recovered.LastSuccessAt.After(*before.LastSuccessAt))
}

func (c *capacityCollector) Collect(ctx context.Context, config map[string]string) (collect.Result, error) {
	c.calls.Add(1)
	return c.stubCollector.Collect(ctx, config)
}

// Real River/Postgres state and the real SyncWorker: a controller restart must
// recover the same job without spending a failed attempt or collecting early.
func TestCapacitySnoozeSurvivesRestartBeforeRealSync(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	defer pool.Close()
	ch, err := db.NewCH(ctx, chDSN, 0)
	require.NoError(t, err)
	defer ch.Close()
	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)
	conns := connector.NewService(connector.NewPGRepo(pool), cipher)
	id := "capacity-" + time.Now().Format("150405.000000000")
	conn, err := conns.Create(ctx, connector.TypeGitHub, id, map[string]string{"app_id": "1", "installation_id": "2", "private_key_pem": "k"}, "")
	require.NoError(t, err)
	defer func() { _, _ = pool.Exec(ctx, "DELETE FROM connectors WHERE id=$1", conn.ID) }()
	collector := &capacityCollector{stubCollector: stubCollector{assetID: id}}
	registry := collect.NewRegistry()
	registry.Register(connector.TypeGitHub, collector)
	assets := asset.NewService(asset.NewCHRepo(ch))
	queue := "capacity_" + strconv.FormatInt(time.Now().UnixNano(), 10)
	var used atomic.Int64
	used.Store(950)
	newClient := func() *river.Client[pgx.Tx] {
		controller := worklimit.New(func() (worklimit.Sample, error) {
			return worklimit.Sample{At: time.Now(), MemoryKnown: true, MemoryLimit: 1000, MemoryUsed: used.Load()}, nil
		})
		controller.Refresh()
		workers := river.NewWorkers()
		river.AddWorker(workers, &SyncWorker{connectors: conns, registry: registry, assets: assets, findings: finding.NewService(finding.NewCHRepo(ch)), checks: checks.Default()})
		client, e := river.NewClient(riverpgxv5.New(pool), &river.Config{Workers: workers, Queues: map[string]river.QueueConfig{queue: {MaxWorkers: 1}}, Middleware: WorkerMiddleware(controller, nil)})
		require.NoError(t, e)
		return client
	}
	first := newClient()
	inserted, err := first.Insert(ctx, SyncConnectorArgs{ConnectorID: conn.ID}, &river.InsertOpts{Queue: queue, MaxAttempts: 1})
	require.NoError(t, err)
	defer func() { _, _ = pool.Exec(ctx, "DELETE FROM river_job WHERE id=$1", inserted.Job.ID) }()
	require.NoError(t, first.Start(ctx))
	defer func() { _ = first.StopAndCancel(context.Background()) }()
	require.Eventually(t, func() bool {
		row, e := first.JobGet(ctx, inserted.Job.ID)
		return e == nil && (row.State == rivertype.JobStateScheduled || row.State == rivertype.JobStateAvailable) && row.ScheduledAt.After(time.Now()) && row.Attempt == 0
	}, 10*time.Second, 20*time.Millisecond)
	require.Zero(t, collector.calls.Load())
	before, err := conns.Get(ctx, conn.ID)
	require.NoError(t, err)
	require.Nil(t, before.LastSyncedAt)
	paused, err := first.JobGet(ctx, inserted.Job.ID)
	require.NoError(t, err)
	require.Contains(t, string(paused.Metadata), "\"snoozes\"")
	require.Empty(t, paused.Errors)
	require.NoError(t, first.Stop(ctx))
	used.Store(100)
	second := newClient()
	require.NoError(t, second.Start(ctx))
	defer func() { _ = second.StopAndCancel(context.Background()) }()
	// Do not edit job state directly: use River's supported retry operation to
	// avoid a fifteen-second wall-clock wait in this correctness test.
	_, err = second.JobRetry(ctx, inserted.Job.ID)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		row, e := second.JobGet(ctx, inserted.Job.ID)
		return e == nil && row.State == rivertype.JobStateCompleted
	}, 20*time.Second, 20*time.Millisecond)
	completed, err := second.JobGet(ctx, inserted.Job.ID)
	require.NoError(t, err)
	require.Equal(t, 1, completed.Attempt)
	require.Empty(t, completed.Errors)
	require.Equal(t, int64(1), collector.calls.Load())
	stored, err := assets.Get(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "repo", stored.Name)
	after, err := conns.Get(ctx, conn.ID)
	require.NoError(t, err)
	require.Equal(t, connector.SyncOK, after.SyncStatus)
}
