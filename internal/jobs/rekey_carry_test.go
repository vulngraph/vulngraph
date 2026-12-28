package jobs

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/supersede"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// fakeSupersessions is supersede.Service over an in-memory store of each finding's
// human state (kind → value), copying a kind only where the new finding has
// none, and recording each pair once — the PGRepo's contract.
type fakeSupersessions struct {
	mu       sync.Mutex
	state    map[string]map[string]string
	recorded map[supersede.Pair]bool
	carried  int
	err      error
}

func newFakeSupersessionStore(state map[string]map[string]string) *fakeSupersessions {
	return &fakeSupersessions{state: state, recorded: map[supersede.Pair]bool{}}
}

func (c *fakeSupersessions) Unrecorded(_ context.Context, pairs []supersede.Pair) ([]supersede.Pair, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []supersede.Pair
	for _, p := range pairs {
		if !c.recorded[p] {
			out = append(out, p)
		}
	}
	return out, nil
}

func (c *fakeSupersessions) Carry(_ context.Context, pairs []supersede.Pair) (supersede.Carried, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return supersede.Carried{}, c.err
	}
	var got supersede.Carried
	for _, p := range pairs {
		if c.recorded[p] {
			continue
		}
		c.recorded[p] = true
		c.carried++
		got.Pairs++
		if c.state[p.NewID] == nil {
			c.state[p.NewID] = map[string]string{}
		}
		for k, v := range c.state[p.OldID] {
			if _, ok := c.state[p.NewID][k]; !ok {
				c.state[p.NewID][k] = v
			}
		}
	}
	return got, nil
}

func (c *fakeSupersessions) supersededBy(old string) []string {
	var out []string
	for p := range c.recorded {
		if p.OldID == old {
			out = append(out, p.NewID)
		}
	}
	sort.Strings(out)
	return out
}

// humanState is what a person attached to the old finding.
func humanState() map[string]string {
	return map[string]string{"suppression": "accepted: not reachable", "note": "tracked in the rebuild", "verdict": "risk_accepted"}
}

func pkgFinding(check, purl string) finding.Finding {
	return finding.Finding{ID: dbutil.DeterministicID(check, purl), Source: "supply_chain", Type: "vulnerable_dependency",
		ResourceType: "package", ResourceID: purl, CheckID: check}
}

const rekeyCheck = "CVE-2026-0001"

// A Debian 12 image rescanned after the re-key records its finding on the
// release-scoped purl. Before it is recorded (and can alert), the old
// finding's suppression, note and verdict are on it; a second scan copies
// nothing again.
func TestImageVulnWorker_CarriesHumanStateToTheRekeyedFinding(t *testing.T) {
	old := pkgFinding(rekeyCheck, legacyBrotli)
	fresh := pkgFinding(rekeyCheck, qualifiedBrotli)
	store := &fakeFindingStore{list: []finding.Finding{old}}
	carrier := newFakeSupersessionStore(map[string]map[string]string{old.ID: humanState()})
	images := &fakeImageStore{imgs: []asset.Asset{
		{ID: "image/sha256:aaa", Type: "container_image", Metadata: map[string]string{"image_id": "sha256:aaa", "image_ref": "registry.example/app:1"}},
	}}
	scanner := &fakeImageScanner{byDigest: map[string]imagevuln.Result{"sha256:aaa": {Findings: []finding.Finding{fresh}}}}
	w := &ImageVulnWorker{scanner: scanner, images: images, assets: &fakeIngester{}, findings: store,
		rekey: rekeyCarry{carrier: carrier, findings: store}}

	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshImageVulnArgs]{}))
	require.Equal(t, humanState(), carrier.state[fresh.ID])
	require.Equal(t, []string{fresh.ID}, carrier.supersededBy(old.ID))
	require.Len(t, store.recorded, 1)

	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshImageVulnArgs]{}))
	require.Equal(t, 1, carrier.carried, "a recorded pair is never carried twice")
}

// One node two releases shared splits into one finding per release, and each
// inherits the state. A predecessor that was never recorded carries nothing:
// no state is invented. A failed carry fails the record, so the new finding is
// never written without the state it inherits.
func TestRekeyCarry_SplitNodeAndUnknownPredecessor(t *testing.T) {
	old := pkgFinding(rekeyCheck, legacyBrotli)
	deb12 := pkgFinding(rekeyCheck, qualifiedBrotli)
	deb11 := pkgFinding(rekeyCheck, "pkg:deb/debian/libbrotli1@1.0.9-2+deb12u1?distro=debian-11")
	orphan := pkgFinding(rekeyCheck, "pkg:deb/debian/curl@7.88.1-10+deb12u5?distro=debian-12")
	language := pkgFinding(rekeyCheck, "pkg:npm/lodash@4.17.21")
	store := &fakeFindingStore{list: []finding.Finding{old}}
	carrier := newFakeSupersessionStore(map[string]map[string]string{old.ID: humanState()})
	c := rekeyCarry{carrier: carrier, findings: store}

	require.NoError(t, c.carry(context.Background(), []finding.Finding{deb12, deb11, orphan, language}))
	require.Equal(t, humanState(), carrier.state[deb12.ID])
	require.Equal(t, humanState(), carrier.state[deb11.ID])
	require.Empty(t, carrier.state[orphan.ID], "no predecessor was recorded: nothing to carry")
	require.ElementsMatch(t, []string{deb11.ID, deb12.ID}, carrier.supersededBy(old.ID))
	require.Equal(t, 2, carrier.carried)

	failing := newFakeSupersessionStore(map[string]map[string]string{})
	failing.err = errors.New("postgres unavailable")
	require.Error(t, rekeyCarry{carrier: failing, findings: store}.carry(context.Background(), []finding.Finding{deb12}))
	require.NoError(t, rekeyCarry{}.carry(context.Background(), []finding.Finding{deb12}), "unwired carries nothing")
}

// A fleet finding re-keyed under the release-scoped purl is the same fleet's
// finding: its predecessor id keeps the fleet.
func TestPredecessorID_FleetFinding(t *testing.T) {
	fleet := "ami:111122223333/ami-1"
	f := finding.Finding{Source: vmVulnSource, CheckID: rekeyCheck,
		ID:       dbutil.DeterministicID("vm-fleet", rekeyCheck, qualifiedBrotli, fleet),
		Metadata: map[string]string{"purl": qualifiedBrotli, "fleet_kind": "ami", "fleet_id": "111122223333/ami-1"}}
	old, ok := predecessorID(f)
	require.True(t, ok)
	require.Equal(t, dbutil.DeterministicID("vm-fleet", rekeyCheck, legacyBrotli, fleet), old)

	_, ok = predecessorID(pkgFinding(rekeyCheck, legacyBrotli))
	require.False(t, ok, "an unqualified finding supersedes nothing")
}

// The reconcile is the periodic half: a new finding recorded before the carry
// existed (or whose carry was lost) gets its predecessor's state on the next
// refresh_osv, before the predecessor is withdrawn as superseded once its
// node departs. A second run is a no-op.
func TestOSVWorker_ReconcileCarriesBeforeWithdrawingSuperseded(t *testing.T) {
	old := pkgFinding(rekeyCheck, legacyBrotli)
	old.LastRecordedAt = lapsedAt
	fresh := pkgFinding(rekeyCheck, qualifiedBrotli)
	fresh.LastRecordedAt = lapsedAt
	store := &fakeFindingStore{list: []finding.Finding{old, fresh}}
	carrier := newFakeSupersessionStore(map[string]map[string]string{old.ID: humanState()})
	live := pkgAsset(qualifiedBrotli, "Debian:12", "libbrotli1", "1.0.9-2+deb12u1")
	live.Metadata["source_package"] = "brotli"
	w := &OSVWorker{
		querier:    &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{}},
		assets:     &fakePackageStore{assets: []asset.Asset{live}},
		findings:   store,
		departures: goneEvidence(legacyBrotli).readers(),
		// The record path finds no predecessor here (noFindings), so only the
		// reconcile sweep can carry the state.
		rekey: rekeyCarry{carrier: carrier, findings: noFindings{}},
	}
	// The release-scoped finding was raised this run (stamped answered), so
	// the reconcile does not close it as fixed.
	w.querier = &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{
		{Ecosystem: "Debian:12", Name: "brotli", Version: "1.0.9-2+deb12u1"}: {{ID: rekeyCheck, Severity: finding.SeverityHigh}},
	}}

	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
	require.Equal(t, humanState(), carrier.state[fresh.ID])
	require.Equal(t, []string{fresh.ID}, carrier.supersededBy(old.ID))
	require.Equal(t, finding.ReasonWithdrawn, store.reasons[old.ID], "the predecessor is withdrawn, its link naming the new id")
	require.NotContains(t, store.reasons, fresh.ID)

	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
	require.Equal(t, 1, carrier.carried, "running it twice is a no-op")
}

// noFindings is a by-id read that finds nothing.
type noFindings struct{}

func (noFindings) ByIDs(context.Context, []string) ([]finding.Finding, error) { return nil, nil }
