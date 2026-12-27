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
	"github.com/vulngraph/vulngraph/internal/distro"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

const (
	noble          = "Ubuntu:24.04:LTS"
	backportedAWS  = "7.0.0-1021.22~24.04.1"
	backportedPurl = "pkg:deb/ubuntu/linux-aws@" + backportedAWS
)

// The backported kernel's "~24.04.1" suffix sorts it BELOW the plain upload
// in Debian ordering, so a record for the release's own linux-aws source fixed
// at 7.0.0-1021.22 reads the installed kernel as affected although the fix is
// in its build. That is the binary-name question; the job must ask the source
// the version names (linux-aws-7.0), whose answer leaves the kernel clean, and
// withdraw what the binary-name question raised.
func TestOSVWorker_BackportedKernelBelowTheFixInDebianOrderIsNotAffected(t *testing.T) {
	const fixedInRelease = "7.0.0-1021.22"
	require.Negative(t, distro.CompareDpkg(backportedAWS, fixedInRelease),
		"the backport suffix sorts the installed kernel below the release source's fix")

	binary := osv.Package{Ecosystem: noble, Name: "linux-aws", Version: backportedAWS}
	source := osv.Package{Ecosystem: noble, Name: "linux-aws-7.0", Version: backportedAWS}
	legacyID := dbutil.DeterministicID("CVE-2020-14356", backportedPurl)
	q := &fakeOSVQuerier{
		affected: map[osv.Package][]osv.Vuln{
			binary: {ubuntuRecord(t, "CVE-2020-14356", noble, "linux-aws")},
			source: {},
		},
		known: map[string]bool{"linux-aws-7.0": true},
	}
	store := &fakeFindingStore{list: []finding.Finding{{
		ID: legacyID, Source: "supply_chain", ResourceType: "package", ResourceID: backportedPurl,
		CheckID: "CVE-2020-14356", Metadata: map[string]string{"advisory": "UBUNTU-CVE-2020-14356"},
	}}}
	w := &OSVWorker{
		querier:  q,
		assets:   &fakePackageStore{assets: []asset.Asset{pkgAsset(backportedPurl, noble, "linux-aws", backportedAWS)}},
		findings: store,
	}
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
	require.Equal(t, []osv.Package{source}, q.queried, "never asked by the binary's own name")
	require.Empty(t, store.recorded, "the release source's advisory raises nothing on the backport")
	require.Equal(t, finding.ReasonWithdrawn, store.reasons[legacyID])
}

// A remapped kernel stamped scanned under its source question is skipped by
// the incremental scan, so the run that first asked that question is not the
// only chance to withdraw what the binary-name question raised: any later run
// withdraws it from the stamp. Findings the source question raised, and image
// scanner findings, stay.
func TestReconcileSupplyChain_StampedKernelWithdrawsTheReplacedQuestion(t *testing.T) {
	kernel := unsourcedQuestion{asked: "linux-aws-7.0", binary: "linux-aws"}
	id := func(cve string) string { return dbutil.DeterministicID(cve, backportedPurl) }
	open := func(cve string, meta map[string]string) finding.Finding {
		return finding.Finding{ID: id(cve), Source: "supply_chain", ResourceType: "package",
			ResourceID: backportedPurl, CheckID: cve, Metadata: meta}
	}
	tests := []struct {
		name      string
		remaps    map[string]unsourcedQuestion
		meta      map[string]string
		withdrawn bool
	}{
		{"legacy binary-name finding", map[string]unsourcedQuestion{backportedPurl: kernel}, map[string]string{"advisory": "UBUNTU-CVE-1"}, true},
		{"stamped with the binary name", map[string]unsourcedQuestion{backportedPurl: kernel}, map[string]string{advisoryQueryKey: "linux-aws"}, true},
		{"raised by the source question", map[string]unsourcedQuestion{backportedPurl: kernel}, map[string]string{advisoryQueryKey: "linux-aws-7.0"}, false},
		{"raised by the image scanner", map[string]unsourcedQuestion{backportedPurl: kernel}, map[string]string{"origin": "container_image"}, false},
		{"purl not stamped", nil, map[string]string{"advisory": "UBUNTU-CVE-1"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := open("CVE-2026-0001", tc.meta)
			store := &fakeFindingStore{list: []finding.Finding{f}}
			w := &OSVWorker{findings: store}
			inv := packageInventory{ids: map[string]bool{backportedPurl: true}, listedAt: time.Now()}
			_, _, err := w.reconcileSupplyChain(context.Background(), inv, reconcileScope{stampedRemaps: tc.remaps}, nil)
			require.NoError(t, err)
			if !tc.withdrawn {
				require.Empty(t, store.resolved)
				return
			}
			require.Len(t, store.resolved, 1)
			require.Equal(t, finding.ReasonWithdrawn, store.reasons[f.ID])
		})
	}
}

// A reconcile that cannot list or resolve fails the run, so the caller stamps
// nothing and the next run asks and reconciles again.
func TestOSVWorker_FailedReconcileFailsTheRun(t *testing.T) {
	source := osv.Package{Ecosystem: noble, Name: "linux-aws-7.0", Version: backportedAWS}
	w := &OSVWorker{
		querier:  &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{source: {}}, known: map[string]bool{"linux-aws-7.0": true}},
		assets:   &fakePackageStore{assets: []asset.Asset{pkgAsset(backportedPurl, noble, "linux-aws", backportedAWS)}},
		findings: &fakeFindingStore{listErr: errors.New("clickhouse down")},
	}
	require.Error(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
}

func TestSupersededQuestion(t *testing.T) {
	kernel := unsourcedQuestion{asked: "linux-aws-7.0", binary: "linux-aws"}
	same := unsourcedQuestion{asked: "libssl3", binary: "libssl3"}
	tests := []struct {
		name string
		meta map[string]string
		q    unsourcedQuestion
		want bool
	}{
		{"legacy finding on a remapped kernel", map[string]string{"advisory": "UBUNTU-CVE-1"}, kernel, true},
		{"stamped with the binary on a remapped kernel", map[string]string{advisoryQueryKey: "linux-aws"}, kernel, true},
		{"stamped with the source question", map[string]string{advisoryQueryKey: "linux-aws-7.0"}, kernel, false},
		{"stamped with another source", map[string]string{advisoryQueryKey: "linux-aws-6.17"}, kernel, false},
		{"image scanner finding", map[string]string{"origin": "container_image"}, kernel, false},
		{"not remapped: the binary question is the current one", map[string]string{advisoryQueryKey: "libssl3"}, same, false},
		{"not remapped, legacy", map[string]string{"advisory": "USN-1"}, same, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, supersededQuestion(finding.Finding{Metadata: tc.meta}, tc.q))
		})
	}
}
