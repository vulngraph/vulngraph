package jobs

import (
	"context"
	"testing"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// The run stops dispatching advisory reads osvReconcileAllowance before its
// deadline. A package not read by then keeps its open finding and gets no
// stamp, so the next run asks it again; the packages read in full are
// stamped and reconciled in the same run.
func TestOSVWorker_ReadDeadlineLeavesUnreadPackagesForTheNextRun(t *testing.T) {
	read := osv.Package{Ecosystem: "npm", Name: "read", Version: "1.0.0"}
	unread := osv.Package{Ecosystem: "npm", Name: "unread", Version: "1.0.0"}
	purl := func(p osv.Package) string { return "pkg:npm/" + p.Name + "@" + p.Version }
	openOn := func(p osv.Package) finding.Finding {
		return finding.Finding{ID: dbutil.DeterministicID("CVE-2026-0001", purl(p)), Source: "supply_chain",
			ResourceType: "package", ResourceID: purl(p), CheckID: "CVE-2026-0001"}
	}
	store := &fakeFindingStore{list: []finding.Finding{openOn(read), openOn(unread)}}
	stamps := &fakeScannedStore{}
	w := &OSVWorker{
		// Both packages' advisories are gone: read in full, each finding would resolve.
		querier: &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{}, slow: map[osv.Package]bool{unread: true}},
		assets: &fakePackageStore{assets: []asset.Asset{
			pkgAsset(purl(read), "npm", "read", "1.0.0"), pkgAsset(purl(unread), "npm", "unread", "1.0.0"),
		}},
		findings: store,
		scanned:  stamps,
	}
	// Less than the reconcile allowance is left: the read deadline has passed.
	ctx, cancel := context.WithTimeout(context.Background(), osvReconcileAllowance/2)
	defer cancel()

	require.NoError(t, w.Work(ctx, &river.Job[RefreshOSVArgs]{}))
	require.Len(t, store.resolved, 1, "only the package read in full reconciles")
	require.Equal(t, openOn(read).ID, store.resolved[0].ID)
	require.Equal(t, []string{"read"}, stamps.marked, "the unread package is not stamped")
}
