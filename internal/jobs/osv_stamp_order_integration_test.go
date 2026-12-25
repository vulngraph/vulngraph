//go:build integration

package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
)

// A refresh whose findings write failed must not stamp the package scanned:
// the stamp is what advisory_check reads as "checked", and a checked package
// with its findings missing reads as checked with 0 findings.
func TestOSVWorker_FailedFindingWriteStampsNothing(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	p := osv.Package{Ecosystem: "npm", Name: "it-osv-stamp-order-" + time.Now().Format("150405.000000"), Version: "1.0.0"}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM osv_scanned_packages WHERE name = $1", p.Name)
	})
	w := &OSVWorker{
		querier: &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{
			p: {{ID: "GHSA-test-0000-0000", Summary: "test advisory", Severity: finding.SeverityHigh}},
		}},
		assets:   &fakePackageStore{assets: []asset.Asset{pkgAsset("pkg:npm/"+p.Name+"@1.0.0", p.Ecosystem, p.Name, p.Version)}},
		findings: &fakeFindingStore{recordErr: errors.New("clickhouse down")},
		pool:     pool,
	}
	require.Error(t, w.Work(ctx, &river.Job[RefreshOSVArgs]{}))

	rows, err := sqlcgen.New(pool).GetScannedPackagesSince(ctx, time.Now().Add(-time.Hour))
	require.NoError(t, err)
	for _, r := range rows {
		require.NotEqual(t, p.Name, r.Name, "a package whose findings were not written was stamped checked")
	}
}

// A refresh waits for one in progress rather than running beside it.
func TestOSVWorker_WaitsForARunInProgress(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	holder, err := pool.Acquire(ctx)
	require.NoError(t, err)
	defer holder.Release()
	var got bool
	require.NoError(t, holder.QueryRow(ctx, "SELECT pg_try_advisory_lock(hashtextextended($1, 0))", osvRunLock).Scan(&got))
	require.True(t, got)
	defer func() { _, _ = holder.Exec(ctx, "SELECT pg_advisory_unlock(hashtextextended($1, 0))", osvRunLock) }()

	w := &OSVWorker{querier: &fakeOSVQuerier{}, assets: &fakePackageStore{}, findings: &fakeFindingStore{}, pool: pool}
	var snooze *river.JobSnoozeError
	require.ErrorAs(t, w.Work(ctx, &river.Job[RefreshOSVArgs]{JobRow: &rivertype.JobRow{Attempt: 1}}), &snooze)
}
