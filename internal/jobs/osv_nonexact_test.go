package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
)

func TestOSVWorkerWithdrawsNonExactAndHolderMatchesWithoutClaimingChecked(t *testing.T) {
	rangeID := "pkg:npm/example@%5E8.3.8"
	holderID := "pkg:npm/fs@0.0.1-security"
	rangePkg := osv.Package{Ecosystem: "npm", Name: "example", Version: "%5E8.3.8"}
	holderPkg := osv.Package{Ecosystem: "npm", Name: "fs", Version: "0.0.1-security"}
	stamps := &fakeScannedStore{rows: []sqlcgen.OsvScannedPackage{
		{Ecosystem: rangePkg.Ecosystem, Name: rangePkg.Name, Version: rangePkg.Version, ScannedAt: time.Now()},
		{Ecosystem: holderPkg.Ecosystem, Name: holderPkg.Name, Version: holderPkg.Version, ScannedAt: time.Now()},
	}}
	bad := legacyFinding("CVE-2025-0001", rangeID)
	mal := legacyFinding("MAL-2025-21003", holderID)
	ordinary := legacyFinding("CVE-2025-0002", holderID)
	sourcedID := "pkg:deb/debian/libexample@1.0-1"
	sourced := pkgAsset(sourcedID, "Debian:12", "libexample", "1.0-1")
	sourced.Metadata[pkginventory.MetaSourcePackage] = "example"
	sourced.Metadata[pkginventory.MetaSourceVersion] = ">=1.0"
	sourcedFinding := legacyFinding("CVE-2025-0003", sourcedID)
	store := &fakeFindingStore{list: []finding.Finding{bad, mal, ordinary, sourcedFinding}}
	q := &fakeOSVQuerier{}
	w := &OSVWorker{querier: q, scanned: stamps, findings: store, assets: &fakePackageStore{assets: []asset.Asset{
		pkgAsset(rangeID, rangePkg.Ecosystem, rangePkg.Name, rangePkg.Version),
		pkgAsset(holderID, holderPkg.Ecosystem, holderPkg.Name, holderPkg.Version),
		sourced,
	}}}
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
	require.Empty(t, q.queried)
	require.Empty(t, q.checked, "constraints are not sent to the name-only inferred-source check")
	require.Empty(t, stamps.marked)
	require.Len(t, store.resolved, 2)
	require.Equal(t, finding.ReasonWithdrawn, store.reasons[bad.ID])
	require.Equal(t, finding.ReasonWithdrawn, store.reasons[mal.ID])
	require.NotContains(t, store.reasons, ordinary.ID)
	require.NotContains(t, store.reasons, sourcedFinding.ID, "an invalid source version does not invalidate the installed version")
}
