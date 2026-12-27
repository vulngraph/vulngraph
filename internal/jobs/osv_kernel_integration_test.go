//go:build integration

package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// uniqueBackport is a backported 24.04 AWS 7.0 kernel version no other test
// stamps: UbuntuKernelSource maps it to linux-aws-7.0.
func uniqueBackport() string {
	return fmt.Sprintf("7.0.0-%d.22~24.04.1", 100000+time.Now().UnixNano()%900000)
}

// A remapped kernel stamped under its source question is skipped by the scan;
// the findings the replaced binary-name question raised are withdrawn anyway,
// on this run, not left open until the stamp ages out.
func TestOSVWorker_StampedKernelWithdrawsBinaryNameFindings(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	version := uniqueBackport()
	src := osv.Package{Ecosystem: noble, Name: "linux-aws-7.0", Version: version}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM osv_scanned_packages WHERE name = $1 AND version = $2", src.Name, version)
	})
	require.NoError(t, sqlcgen.New(pool).MarkPackagesScanned(ctx, sqlcgen.MarkPackagesScannedParams{
		Ecosystems: []string{src.Ecosystem}, Names: []string{src.Name}, Versions: []string{version},
	}))

	purl := "pkg:deb/ubuntu/linux-aws@" + version
	legacyID := dbutil.DeterministicID("CVE-2020-14356", purl)
	keptID := dbutil.DeterministicID("CVE-2026-0002", purl)
	store := &fakeFindingStore{list: []finding.Finding{
		{ID: legacyID, Source: "supply_chain", ResourceType: "package", ResourceID: purl, CheckID: "CVE-2020-14356",
			Metadata: map[string]string{"advisory": "UBUNTU-CVE-2020-14356"}},
		{ID: keptID, Source: "supply_chain", ResourceType: "package", ResourceID: purl, CheckID: "CVE-2026-0002",
			Metadata: map[string]string{advisoryQueryKey: src.Name}},
	}}
	// The stamping run saw this purl: a remapped kernel whose first sighting
	// is unknown is asked again instead (TestOSVWorker_StampedPackages).
	node := pkgAsset(purl, noble, "linux-aws", version)
	node.FirstDiscoveredAt = time.Now().Add(-time.Hour)
	q := &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{}}
	w := &OSVWorker{
		querier:  q,
		assets:   &fakePackageStore{assets: []asset.Asset{node}},
		findings: store,
		pool:     pool,
	}
	require.NoError(t, w.Work(ctx, &river.Job[RefreshOSVArgs]{}))
	require.NotContains(t, q.queried, src, "stamped: not asked again")
	require.Len(t, store.resolved, 1)
	require.Equal(t, finding.ReasonWithdrawn, store.reasons[legacyID])
}

// A run whose reconcile failed stamps nothing: the stamp would skip the
// package for osvRescanAfter with its withdrawn findings still open.
func TestOSVWorker_FailedReconcileStampsNothing(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	version := uniqueBackport()
	src := osv.Package{Ecosystem: noble, Name: "linux-aws-7.0", Version: version}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM osv_scanned_packages WHERE name = $1 AND version = $2", src.Name, version)
	})
	w := &OSVWorker{
		querier:  &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{src: {}}, known: map[string]bool{src.Name: true}},
		assets:   &fakePackageStore{assets: []asset.Asset{pkgAsset("pkg:deb/ubuntu/linux-aws@"+version, noble, "linux-aws", version)}},
		findings: &fakeFindingStore{listErr: errors.New("clickhouse down")},
		pool:     pool,
	}
	require.Error(t, w.Work(ctx, &river.Job[RefreshOSVArgs]{}))

	rows, err := sqlcgen.New(pool).GetScannedPackagesSince(ctx, time.Now().Add(-time.Hour))
	require.NoError(t, err)
	for _, r := range rows {
		require.False(t, r.Name == src.Name && r.Version == version, "a package whose reconcile failed was stamped checked")
	}
}
