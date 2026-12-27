package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// fakeScannedStore is the osv_scanned_packages table in memory.
type fakeScannedStore struct {
	rows   []sqlcgen.OsvScannedPackage
	marked []string
}

func (f *fakeScannedStore) GetScannedPackagesSince(_ context.Context, cutoff time.Time) ([]sqlcgen.OsvScannedPackage, error) {
	var out []sqlcgen.OsvScannedPackage
	for _, r := range f.rows {
		if !r.ScannedAt.Before(cutoff) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeScannedStore) DeleteOrphanedScannedPackages(context.Context, sqlcgen.DeleteOrphanedScannedPackagesParams) (int64, error) {
	return 0, nil
}

func (f *fakeScannedStore) MarkPackagesScanned(_ context.Context, arg sqlcgen.MarkPackagesScannedParams) error {
	f.marked = append(f.marked, arg.Names...)
	return nil
}

func stampedAt(p osv.Package, at time.Time) *fakeScannedStore {
	return &fakeScannedStore{rows: []sqlcgen.OsvScannedPackage{{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, ScannedAt: at}}}
}

func legacyFinding(cve, purl string) finding.Finding {
	return finding.Finding{ID: dbutil.DeterministicID(cve, purl), Source: "supply_chain", ResourceType: "package",
		ResourceID: purl, CheckID: cve, Metadata: map[string]string{"advisory": "UBUNTU-" + cve}}
}

// A held, stamped package is withdrawn from only for a remapped kernel the
// stamping run saw. A sourced binary asked by its source (libssl3 as openssl)
// is not remapped: its legacy findings were raised by the source question and
// stay open. A remapped kernel whose first sighting is unknown is asked again
// instead of withdrawn under a stamp that may not have recorded its findings.
func TestOSVWorker_StampedPackages(t *testing.T) {
	stamp := time.Now().Add(-time.Hour)
	before := stamp.Add(-time.Hour)
	kernelSrc := osv.Package{Ecosystem: noble, Name: "linux-aws-7.0", Version: backportedAWS}
	opensslSrc := osv.Package{Ecosystem: noble, Name: "openssl", Version: "3.0.13-0ubuntu3.5"}
	libssl := "pkg:deb/ubuntu/libssl3@3.0.13-0ubuntu3.5"
	kernel := func(firstSeen time.Time) asset.Asset {
		a := pkgAsset(backportedPurl, noble, "linux-aws", backportedAWS)
		a.FirstDiscoveredAt = firstSeen
		return a
	}
	sourced := pkgAsset(libssl, noble, "libssl3", opensslSrc.Version)
	sourced.Metadata[pkginventory.MetaSourcePackage] = "openssl"
	sourced.FirstDiscoveredAt = before

	tests := []struct {
		name      string
		stamped   osv.Package
		node      asset.Asset
		purl      string
		asked     []osv.Package
		withdrawn bool
	}{
		{"remapped kernel seen by the stamping run", kernelSrc, kernel(before), backportedPurl, nil, true},
		{"remapped kernel first seen unknown is asked again", kernelSrc, kernel(time.Time{}), backportedPurl, []osv.Package{kernelSrc}, true},
		{"sourced binary asked by its source", opensslSrc, sourced, libssl, nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			legacy := legacyFinding("CVE-2020-14356", tc.purl)
			store := &fakeFindingStore{list: []finding.Finding{legacy}}
			q := &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{}, known: map[string]bool{kernelSrc.Name: true}}
			w := &OSVWorker{
				querier:  q,
				assets:   &fakePackageStore{assets: []asset.Asset{tc.node}},
				findings: store,
				scanned:  stampedAt(tc.stamped, stamp),
			}
			require.NoError(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
			require.Equal(t, tc.asked, q.queried)
			if !tc.withdrawn {
				require.Empty(t, store.resolved)
				return
			}
			require.Len(t, store.resolved, 1)
			require.Equal(t, finding.ReasonWithdrawn, store.reasons[legacy.ID])
		})
	}
}

// A reconcile error on the nothing-to-scan path fails the run too: it is the
// only reconcile a fully stamped inventory gets.
func TestOSVWorker_FailedReconcileWithNothingToScanFailsTheRun(t *testing.T) {
	kernelSrc := osv.Package{Ecosystem: noble, Name: "linux-aws-7.0", Version: backportedAWS}
	node := pkgAsset(backportedPurl, noble, "linux-aws", backportedAWS)
	node.FirstDiscoveredAt = time.Now().Add(-2 * time.Hour)
	q := &fakeOSVQuerier{}
	w := &OSVWorker{
		querier:  q,
		assets:   &fakePackageStore{assets: []asset.Asset{node}},
		findings: &fakeFindingStore{listErr: errors.New("clickhouse down")},
		scanned:  stampedAt(kernelSrc, time.Now().Add(-time.Hour)),
	}
	require.Error(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
	require.Empty(t, q.queried, "everything was stamped: the nothing-to-scan path ran")
}

// A failed reconcile on the scan path stamps nothing.
func TestOSVWorker_FailedReconcileStampsNothing_Unit(t *testing.T) {
	kernelSrc := osv.Package{Ecosystem: noble, Name: "linux-aws-7.0", Version: backportedAWS}
	stamps := &fakeScannedStore{}
	w := &OSVWorker{
		querier:  &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{kernelSrc: {}}, known: map[string]bool{kernelSrc.Name: true}},
		assets:   &fakePackageStore{assets: []asset.Asset{pkgAsset(backportedPurl, noble, "linux-aws", backportedAWS)}},
		findings: &fakeFindingStore{listErr: errors.New("clickhouse down")},
		scanned:  stamps,
	}
	require.Error(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
	require.Empty(t, stamps.marked)
}

// A finding this run recorded is never withdrawn by the stamped-kernel rule,
// whatever its metadata says.
func TestReconcileSupplyChain_StampedKernelKeepsWhatThisRunFound(t *testing.T) {
	legacy := legacyFinding("CVE-2026-0001", backportedPurl)
	store := &fakeFindingStore{list: []finding.Finding{legacy}}
	w := &OSVWorker{findings: store}
	inv := packageInventory{ids: map[string]bool{backportedPurl: true}, listedAt: time.Now()}
	scope := reconcileScope{stampedRemaps: map[string]unsourcedQuestion{backportedPurl: {asked: "linux-aws-7.0", binary: "linux-aws"}}}
	_, _, err := w.reconcileSupplyChain(context.Background(), inv, scope, []finding.Finding{{ID: legacy.ID}})
	require.NoError(t, err)
	require.Empty(t, store.resolved)
}

// An underived fix gives a fleet nothing to bake into its image.
func TestFleetRemediation_UnderivedFix(t *testing.T) {
	for _, kind := range []string{"asg", "instance_group", "ami", "instance"} {
		require.Equal(t, finding.NoFixedVersionRemediation, fleetRemediation(vmFleet{kind: kind}, finding.NoFixedVersionRemediation), kind)
	}
	require.Contains(t, fleetRemediation(vmFleet{kind: "asg"}, "Upgrade openssl to 3.5.7-r0."), "launch template")
}
