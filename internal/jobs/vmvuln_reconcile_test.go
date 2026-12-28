package jobs

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

const upgradedPurl = "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.12"

func openFleet(id, kind, fleetID string) finding.Finding {
	return finding.Finding{ID: id, Source: vmVulnSource, CheckID: "CVE-2023-0286", Metadata: map[string]string{
		"fleet_kind": kind, "fleet_id": fleetID, "purl": testPurl, "package_finding_id": "pkgfinding",
	}}
}

func stale(a asset.Asset) asset.Asset {
	a.LastSeen = time.Now().Add(-5 * 24 * time.Hour)
	return a
}

// The reconcile acts on evidence only: a fleet whose every member the sync
// recorded deleted is gone, a re-inventoried fleet running a newer version is fixed, one
// that dropped the package is resource_gone, and a fleet with a dark member or
// one that simply stopped being collected keeps its finding.
func TestVMVuln_ReconcileOnEvidence(t *testing.T) {
	inv := &fakeVMInventory{byType: map[string][]asset.Asset{"ec2_instance": {
		ec2("i-upgraded", "", "ami-1", asset.PackageInventorySSM),
		ec2("i-removed", "", "ami-3", asset.PackageInventorySSM),
		ec2("i-known", "", "ami-2", asset.PackageInventorySSM),
		ec2("i-dark", "", "ami-2", asset.PackageInventoryNone),
		stale(ec2("i-terminated", "", "ami-9", asset.PackageInventorySSM)),
	}}, edges: []asset.Edge{
		{SrcID: "i-upgraded", SrcType: "ec2_instance", DstID: upgradedPurl, DstType: "package", EdgeType: "runs_package"},
	}}
	fs := &fakeVMVulnFindings{open: []finding.Finding{
		openFleet("f-upgraded", "ami", "111122223333/ami-1"),
		openFleet("f-removed", "ami", "111122223333/ami-3"),
		openFleet("f-dark", "ami", "111122223333/ami-2"),
		openFleet("f-gone", "ami", "111122223333/ami-9"),
	}}
	deleted := &fakeDepartures{deleted: map[string]time.Time{"i-terminated": time.Now().Add(-4 * 24 * time.Hour)}}
	require.NoError(t, (&VMVulnWorker{assets: inv, findings: fs, deletions: deleted}).Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Equal(t, []string{"f-upgraded"}, fs.resolved[finding.ReasonFixed], "an upgrade on the fleet is the fix")
	require.ElementsMatch(t, []string{"f-removed", "f-gone"}, fs.resolved[finding.ReasonResourceGone])

	// A truncated VM listing resolves nothing.
	many := make([]asset.Asset, listVMLimit)
	for i := range many {
		many[i] = ec2("i-x", "", "ami-1", asset.PackageInventorySSM)
	}
	inv.byType["ec2_instance"] = many
	fs.resolved = nil
	require.NoError(t, (&VMVulnWorker{assets: inv, findings: fs}).Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Empty(t, fs.resolved)
}

// An upgrade only fixes what it fixes: a newer version still carrying the same
// CVE is a departure from the old purl, and a downgrade is never a fix.
func TestVMVuln_UpgradeMustBeNewerAndCured(t *testing.T) {
	const downgraded = "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.8"
	for _, tc := range []struct {
		name       string
		runs       string
		vulnerable bool
		want       finding.ResolutionReason
	}{
		{"newer and cured", upgradedPurl, false, finding.ReasonFixed},
		{"newer but still vulnerable", upgradedPurl, true, finding.ReasonResourceGone},
		{"downgraded", downgraded, false, finding.ReasonResourceGone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv := &fakeVMInventory{
				byType: map[string][]asset.Asset{"ec2_instance": {ec2("i-a", "", "ami-1", asset.PackageInventorySSM)}},
				edges:  []asset.Edge{{SrcID: "i-a", SrcType: "ec2_instance", DstID: tc.runs, DstType: "package", EdgeType: "runs_package"}},
			}
			fs := &fakeVMVulnFindings{byResource: map[string][]finding.Finding{},
				open: []finding.Finding{openFleet("f", "ami", "111122223333/ami-1")}}
			if tc.vulnerable {
				still := pkgCVE()
				still.ID, still.ResourceID = "pkg-new", tc.runs
				fs.byResource[tc.runs] = []finding.Finding{still}
			}
			require.NoError(t, (&VMVulnWorker{assets: inv, findings: fs}).Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
			require.Equal(t, []string{"f"}, fs.resolved[tc.want])
		})
	}
}

// A fleet key no listed VM maps to any more (a member's ASG tag appeared, or
// every member aged out of the listing) has nothing left to judge it: its
// finding resolves once older than the absence fallback, never held forever.
func TestVMVuln_UnlistedFleetAgesOut(t *testing.T) {
	inv := &fakeVMInventory{byType: map[string][]asset.Asset{"ec2_instance": {
		ec2("i-a", "web", "ami-1", asset.PackageInventorySSM), // now keyed by its ASG, not the AMI
	}}}
	young := openFleet("f-young", "ami", "111122223333/ami-1")
	young.LastRecordedAt = time.Now().Add(-absenceFallback + time.Hour)
	old := openFleet("f-old", "ami", "111122223333/ami-2")
	old.LastRecordedAt = time.Now().Add(-absenceFallback - time.Hour)
	fs := &fakeVMVulnFindings{open: []finding.Finding{young, old}}
	require.NoError(t, (&VMVulnWorker{assets: inv, findings: fs}).Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Equal(t, map[finding.ResolutionReason][]string{finding.ReasonResourceGone: {"f-old"}}, fs.resolved)
}

// An expired connector credential stops collection of the whole account: every
// VM's last_seen lapses together. That is not a fleet terminating.
func TestVMVuln_CollectionOutageResolvesNothing(t *testing.T) {
	inv := &fakeVMInventory{byType: map[string][]asset.Asset{"ec2_instance": {
		stale(ec2("i-a", "web", "ami-1", asset.PackageInventorySSM)),
		stale(ec2("i-b", "web", "ami-1", asset.PackageInventorySSM)),
	}}}
	fs := &fakeVMVulnFindings{open: []finding.Finding{openFleet("f-web", "asg", "111122223333/eu-west-1/web")}}
	require.NoError(t, (&VMVulnWorker{assets: inv, findings: fs}).Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Empty(t, fs.resolved, "a whole scope going quiet proves no member deleted")

	// A PARTIAL sweep (one zone failing, a paging error) keeps stamping the
	// siblings it did return; the members it missed have no recorded deletion
	// — the sync deletes only on a complete, covered enumeration — so the fleet
	// stays open.
	inv.byType["ec2_instance"] = []asset.Asset{
		stale(ec2("i-a", "web", "ami-1", asset.PackageInventorySSM)),
		ec2("i-other", "", "ami-7", asset.PackageInventorySSM),
	}
	require.NoError(t, (&VMVulnWorker{assets: inv, findings: fs, deletions: &fakeDepartures{}}).Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Empty(t, fs.resolved, "a fresh sibling is no proof a missing member was deleted")

	// Bounded: a member unseen past the absence fallback is presumed gone.
	long := ec2("i-a", "web", "ami-1", asset.PackageInventorySSM)
	long.LastSeen = time.Now().Add(-absenceFallback - time.Hour)
	inv.byType["ec2_instance"] = []asset.Asset{long}
	require.NoError(t, (&VMVulnWorker{assets: inv, findings: fs}).Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Equal(t, []string{"f-web"}, fs.resolved[finding.ReasonResourceGone])
}

// A fleet still running the purl lost its fleet finding because the package
// finding closed: it inherits that reason — but never resource_gone, which a
// fleet running the package contradicts.
func TestVMVuln_StillRunningInheritsPackageReason(t *testing.T) {
	for _, tc := range []struct {
		pkgReason finding.ResolutionReason
		want      finding.ResolutionReason // "" = withheld
	}{
		{finding.ReasonFixed, finding.ReasonFixed},
		{finding.ReasonManual, finding.ReasonManual},
		{finding.ReasonResourceGone, ""},
	} {
		t.Run(string(tc.pkgReason), func(t *testing.T) {
			pkg := pkgCVE()
			pkg.ResolvedAt, pkg.ResolutionReason = time.Now(), tc.pkgReason
			inv := &fakeVMInventory{
				byType: map[string][]asset.Asset{"ec2_instance": {ec2("i-a", "", "ami-1", asset.PackageInventorySSM)}},
				edges:  []asset.Edge{runsPkg("i-a")},
			}
			fs := &fakeVMVulnFindings{
				byResource: map[string][]finding.Finding{testPurl: {pkg}},
				open:       []finding.Finding{openFleet("f", "ami", "111122223333/ami-1")},
			}
			require.NoError(t, (&VMVulnWorker{assets: inv, findings: fs}).Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
			if tc.want == "" {
				require.Empty(t, fs.resolved)
				return
			}
			require.Equal(t, map[finding.ResolutionReason][]string{tc.want: {"f"}}, fs.resolved)
		})
	}
}

// The finding stays on the member it already sits on while that member stays
// eligible — no resource churn pass to pass — but moves to an exposed member
// when one appears, so must-fix still sees the exposure.
func TestVMVuln_RepresentativeIsSticky(t *testing.T) {
	inv := &fakeVMInventory{
		byType: map[string][]asset.Asset{"ec2_instance": {
			ec2("i-a", "web", "ami-1", asset.PackageInventorySSM),
			ec2("i-b", "web", "ami-1", asset.PackageInventorySSM),
			ec2("i-c", "web", "ami-1", asset.PackageInventorySSM),
		}},
		edges: []asset.Edge{runsPkg("i-a"), runsPkg("i-b"), runsPkg("i-c")},
	}
	fs := &fakeVMVulnFindings{byResource: map[string][]finding.Finding{testPurl: {pkgCVE()}}}
	w := &VMVulnWorker{assets: inv, findings: fs}
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Len(t, fs.recorded, 1)
	first := fs.recorded[0]
	require.Equal(t, "i-a", first.ResourceID)

	first.ResourceID = "i-c"
	fs.open, fs.recorded = []finding.Finding{first}, nil
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Equal(t, "i-c", fs.recorded[0].ResourceID, "the previous member is kept while eligible")

	inv.edges = append(inv.edges, asset.Edge{SrcID: "i-b", SrcType: "ec2_instance", DstID: "internet", EdgeType: "exposed_to_internet", Properties: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}})
	fs.recorded = nil
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Equal(t, "i-b", fs.recorded[0].ResourceID, "an exposed member takes precedence")
	require.Equal(t, "i-b", fs.recorded[0].Metadata["exposed_instance_ids"])
}

// failingDeletions is a deletion-record read that fails.
type failingDeletions struct{}

func (failingDeletions) AssetDeletions(context.Context, []string) (map[string]time.Time, error) {
	return nil, errors.New("postgres unavailable")
}

func fleetOn(id, fleetID string, count int, members ...string) finding.Finding {
	f := openFleet(id, "ami", fleetID)
	f.LastRecordedAt = time.Now().Add(-time.Hour) // recent: the absence fallback is far off
	f.Metadata["affected_instances"] = strconv.Itoa(count)
	f.Metadata["affected_instance_ids"] = strings.Join(members, ",")
	return f
}

// A fleet whose instances were deleted and retired has no listed VM left to
// judge it. The sync's recorded deletion of every member it names (the proof
// inventory retirement acts on) resolves it at once instead of after the
// absence fallback. Only a confirmed deletion of every member counts: one
// member without a record, a record older than the member's last sighting, a
// member still listed under another fleet key, a member list cut at
// maxAffectedIDs, an unknown last record, a failed deletion read or a
// truncated VM listing all keep the finding open.
func TestVMVuln_RetiredFleetResolvesOnRecordedDeletion(t *testing.T) {
	live := &fakeVMInventory{byType: map[string][]asset.Asset{"ec2_instance": {
		ec2("i-live", "", "ami-1", asset.PackageInventorySSM),
		// i-moved was a member of ami-5's fleet and now runs under its ASG.
		ec2("i-moved", "web", "ami-5", asset.PackageInventorySSM),
	}}}
	unrecorded := fleetOn("f-unrecorded", "111122223333/ami-3", 1, "i-gone-6")
	unrecorded.LastRecordedAt = time.Time{}
	findings := func() *fakeVMVulnFindings {
		return &fakeVMVulnFindings{open: []finding.Finding{
			fleetOn("f-retired", "111122223333/ami-9", 2, "i-gone-1", "i-gone-2"),
			fleetOn("f-partial", "111122223333/ami-8", 2, "i-gone-3", "i-unproven"),
			fleetOn("f-cut", "111122223333/ami-7", maxAffectedIDs+10, "i-gone-4"),
			fleetOn("f-unnamed", "111122223333/ami-6", 1),
			fleetOn("f-moved", "111122223333/ami-5", 1, "i-moved"),
			fleetOn("f-old-proof", "111122223333/ami-4", 1, "i-gone-5"),
			unrecorded,
		}}
	}
	at := time.Now().Add(-2 * time.Hour)
	// i-gone-5's record predates its last sighting: the finding was recorded
	// an hour ago from a live member, so the member was seen within
	// vmLiveWindow of that, after this deletion.
	old := time.Now().Add(-vmLiveWindow - 2*time.Hour)
	deleted := &fakeDepartures{deleted: map[string]time.Time{
		"i-gone-1": at, "i-gone-2": at, "i-gone-3": at, "i-gone-4": at, "i-moved": at, "i-gone-5": old, "i-gone-6": at,
	}}

	fs := findings()
	require.NoError(t, (&VMVulnWorker{assets: live, findings: fs, deletions: deleted}).Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Equal(t, map[finding.ResolutionReason][]string{finding.ReasonResourceGone: {"f-retired"}}, fs.resolved)

	fs = findings()
	require.NoError(t, (&VMVulnWorker{assets: live, findings: fs, deletions: failingDeletions{}}).Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Empty(t, fs.resolved, "a failed deletion read proves nothing")

	fs = findings()
	require.NoError(t, (&VMVulnWorker{assets: live, findings: fs}).Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Empty(t, fs.resolved, "no deletion reader proves nothing")

	many := make([]asset.Asset, listVMLimit)
	for i := range many {
		many[i] = ec2("i-x", "", "ami-1", asset.PackageInventorySSM)
	}
	fs = findings()
	require.NoError(t, (&VMVulnWorker{assets: &fakeVMInventory{byType: map[string][]asset.Asset{"ec2_instance": many}}, findings: fs, deletions: deleted}).Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Empty(t, fs.resolved, "a truncated listing resolves nothing")
}

// A fleet re-inventoried after its packages' release joined the purl runs the
// same package under the release-scoped purl: its old fleet finding did not
// leave and was not fixed. The same CVE is raised on the new purl with the old
// finding's state carried, and only then is the old one withdrawn. Without a
// recorded carry it stays open. An upgrade across the re-key is a fix when the
// newer version is cured, and resource_gone when it still carries the CVE.
func TestVMVuln_RekeyedPurlIsWithdrawn(t *testing.T) {
	qualified := testPurl + "?distro=ubuntu-22.04-lts"
	newer := upgradedPurl + "?distro=ubuntu-22.04-lts"
	for _, tc := range []struct {
		name       string
		runs       string
		vulnerable bool
		carrier    bool
		want       finding.ResolutionReason // "" = withheld
	}{
		{"same version, carried", qualified, true, true, finding.ReasonWithdrawn},
		{"same version, no carrier", qualified, true, false, ""},
		{"newer version still vulnerable", newer, true, true, finding.ReasonResourceGone},
		{"newer version cured", newer, false, true, finding.ReasonFixed},
		// Not affected on its release: no finding is raised there, so the
		// fleet finding takes its package finding's reason, withdrawn by
		// refresh_osv once the successor stood; while that one is open it waits.
		{"same version, not affected on the release", qualified, false, true, finding.ReasonWithdrawn},
		{"same version, package finding still open", qualified, false, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv := &fakeVMInventory{
				byType: map[string][]asset.Asset{"ec2_instance": {ec2("i-a", "", "ami-1", asset.PackageInventorySSM)}},
				edges:  []asset.Edge{{SrcID: "i-a", SrcType: "ec2_instance", DstID: tc.runs, DstType: "package", EdgeType: "runs_package"}},
			}
			legacy := openFleet(dbutil.DeterministicID("vm-fleet", "CVE-2023-0286", testPurl, "ami:111122223333/ami-1"), "ami", "111122223333/ami-1")
			fs := &fakeVMVulnFindings{byResource: map[string][]finding.Finding{}, open: []finding.Finding{legacy}}
			if tc.vulnerable {
				still := pkgCVE()
				still.ID, still.ResourceID = "pkg-qualified", tc.runs
				fs.byResource[tc.runs] = []finding.Finding{still}
			}
			if strings.HasPrefix(tc.name, "same version, not affected") {
				withdrawn := pkgCVE()
				withdrawn.ResolvedAt, withdrawn.ResolutionReason = time.Now(), finding.ReasonWithdrawn
				fs.byResource[testPurl] = []finding.Finding{withdrawn}
			}
			w := &VMVulnWorker{assets: inv, findings: fs}
			carrier := newFakeSupersessionStore(map[string]map[string]string{legacy.ID: humanState()})
			if tc.carrier {
				w.rekey = rekeyCarry{carrier: carrier, findings: &fakeFindingStore{list: []finding.Finding{legacy}}}
			}
			require.NoError(t, w.Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
			if tc.want == "" {
				require.Empty(t, fs.resolved)
				return
			}
			require.Equal(t, map[finding.ResolutionReason][]string{tc.want: {legacy.ID}}, fs.resolved)
			if tc.vulnerable && tc.runs == qualified {
				require.Len(t, fs.recorded, 1, "the CVE is raised on the purl the fleet runs now")
				require.Equal(t, humanState(), carrier.state[fs.recorded[0].ID], "with the old finding's state")
			}
		})
	}
}

// During a rolling deploy an old worker can write the predecessor after the
// new fleet finding was marked as having none. The pass's own sweep carries
// the pair anyway while the predecessor is open, so it is not stranded.
func TestVMVuln_SweepCarriesAPairMarkedWithoutPredecessor(t *testing.T) {
	qualified := testPurl + "?distro=ubuntu-22.04-lts"
	fleet := "ami:111122223333/ami-1"
	inv := &fakeVMInventory{
		byType: map[string][]asset.Asset{"ec2_instance": {ec2("i-a", "", "ami-1", asset.PackageInventorySSM)}},
		edges:  []asset.Edge{{SrcID: "i-a", SrcType: "ec2_instance", DstID: qualified, DstType: "package", EdgeType: "runs_package"}},
	}
	legacy := openFleet(dbutil.DeterministicID("vm-fleet", "CVE-2023-0286", testPurl, fleet), "ami", "111122223333/ami-1")
	still := pkgCVE()
	still.ID, still.ResourceID = "pkg-qualified", qualified
	fs := &fakeVMVulnFindings{byResource: map[string][]finding.Finding{qualified: {still}}, open: []finding.Finding{legacy}}
	next := dbutil.DeterministicID("vm-fleet", "CVE-2023-0286", qualified, fleet)
	carrier := newFakeSupersessionStore(map[string]map[string]string{legacy.ID: humanState()})
	carrier.checked[next] = true
	w := &VMVulnWorker{assets: inv, findings: fs, rekey: rekeyCarry{carrier: carrier, findings: noFindings{}}}
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Equal(t, humanState(), carrier.state[next])
	require.Equal(t, map[finding.ResolutionReason][]string{finding.ReasonWithdrawn: {legacy.ID}}, fs.resolved)
}

// A host that left the inventory kept its fleet findings open for good when
// its fleet key was still listed by a quiet sibling (stale, not proven gone).
// The confirmed deletion of every member the finding names resolves it then.
// A live sibling whose inventory is unknown still withholds it: that member
// may run the package, and nothing has looked. Nothing short of a confirmed
// deletion resolves it.
func TestVMVuln_DeletedMembersResolveInAListedFleet(t *testing.T) {
	at := time.Now().Add(-2 * time.Hour)
	for _, tc := range []struct {
		name    string
		sibling asset.Asset
		reader  DeletionRecords
		want    bool
	}{
		{"quiet sibling", stale(ec2("i-quiet", "", "ami-1", asset.PackageInventorySSM)),
			&fakeDepartures{deleted: map[string]time.Time{"i-gone": at}}, true},
		{"live sibling with an unknown inventory", ec2("i-dark", "", "ami-1", asset.PackageInventoryNone),
			&fakeDepartures{deleted: map[string]time.Time{"i-gone": at}}, false},
		{"no recorded deletion", stale(ec2("i-quiet", "", "ami-1", asset.PackageInventorySSM)), &fakeDepartures{}, false},
		{"failed deletion read", stale(ec2("i-quiet", "", "ami-1", asset.PackageInventorySSM)), failingDeletions{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv := &fakeVMInventory{byType: map[string][]asset.Asset{"ec2_instance": {tc.sibling}}}
			fs := &fakeVMVulnFindings{open: []finding.Finding{fleetOn("f-host", "111122223333/ami-1", 1, "i-gone")}}
			require.NoError(t, (&VMVulnWorker{assets: inv, findings: fs, deletions: tc.reader}).Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
			if !tc.want {
				require.Empty(t, fs.resolved)
				return
			}
			require.Equal(t, map[finding.ResolutionReason][]string{finding.ReasonResourceGone: {"f-host"}}, fs.resolved)
		})
	}

	// A named member still listed is not gone, even with a deletion record:
	// the row outlived the proof, so the retirement has not run.
	inv := &fakeVMInventory{byType: map[string][]asset.Asset{"ec2_instance": {
		stale(ec2("i-quiet", "", "ami-1", asset.PackageInventorySSM)), stale(ec2("i-gone", "", "ami-1", asset.PackageInventorySSM)),
	}}}
	fs := &fakeVMVulnFindings{open: []finding.Finding{fleetOn("f-host", "111122223333/ami-1", 1, "i-gone")}}
	require.NoError(t, (&VMVulnWorker{assets: inv, findings: fs, deletions: &fakeDepartures{deleted: map[string]time.Time{"i-gone": at}}}).Work(context.Background(), &river.Job[RefreshVMVulnArgs]{}))
	require.Empty(t, fs.resolved)
}
