package jobs

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/supersede"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// fakeSupersessions is supersede.Service over an in-memory store of each
// finding's human state (kind → value), copying a kind only where the new
// finding has none and recording each pair once, last — the service's
// contract over the owning domains' CarryFrom.
type fakeSupersessions struct {
	mu        sync.Mutex
	state     map[string]map[string]string
	recorded  map[supersede.Pair]time.Time
	checked   map[string]bool
	carried   int
	failNew   map[string]bool // a carry to this new id fails
	lookupErr error
}

func newFakeSupersessionStore(state map[string]map[string]string) *fakeSupersessions {
	return &fakeSupersessions{state: state, recorded: map[supersede.Pair]time.Time{}, checked: map[string]bool{}, failNew: map[string]bool{}}
}

func (c *fakeSupersessions) Lookup(_ context.Context, pairs []supersede.Pair) ([]supersede.Pair, map[string]time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lookupErr != nil {
		return nil, nil, c.lookupErr
	}
	var pending []supersede.Pair
	seen := map[string]time.Time{}
	for _, p := range pairs {
		if at, ok := c.recorded[p]; ok {
			seen[p.NewID] = at
			continue
		}
		if !c.checked[p.NewID] {
			pending = append(pending, p)
		}
	}
	return pending, seen, nil
}

func (c *fakeSupersessions) MarkNoPredecessor(_ context.Context, ids []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, id := range ids {
		c.checked[id] = true
	}
	return nil
}

func (c *fakeSupersessions) Carry(_ context.Context, pairs []supersede.Pair, firstSeen map[string]time.Time) (supersede.Carried, []supersede.Failure) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var got supersede.Carried
	var failed []supersede.Failure
	for _, p := range pairs {
		if _, ok := c.recorded[p]; ok {
			continue
		}
		if c.failNew[p.NewID] {
			failed = append(failed, supersede.Failure{Pair: p, Err: errors.New("postgres unavailable")})
			continue
		}
		if c.state[p.NewID] == nil {
			c.state[p.NewID] = map[string]string{}
		}
		for k, v := range c.state[p.OldID] {
			if _, ok := c.state[p.NewID][k]; !ok {
				c.state[p.NewID][k] = v
			}
		}
		c.recorded[p] = firstSeen[p.OldID]
		c.carried++
		got.Pairs++
	}
	return got, failed
}

func (c *fakeSupersessions) Recorded(_ context.Context, pairs []supersede.Pair) (map[supersede.Pair]bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[supersede.Pair]bool{}
	for _, p := range pairs {
		if _, ok := c.recorded[p]; ok {
			out[p] = true
		}
	}
	return out, nil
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

// countingByIDs counts its reads, so a test can see a marked new finding
// costs none.
type countingByIDs struct {
	store *fakeFindingStore
	calls int
}

func (c *countingByIDs) ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error) {
	c.calls++
	return c.store.ByIDs(ctx, ids)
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
// release-scoped purl. Before it can alert, the old finding's suppression,
// note and verdict are on it and its first detection
// is the old one's; a second scan carries nothing again.
func TestImageVulnWorker_CarriesHumanStateToTheRekeyedFinding(t *testing.T) {
	old := pkgFinding(rekeyCheck, legacyBrotli)
	old.FirstDetectedAt = time.Now().Add(-60 * 24 * time.Hour)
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
	require.WithinDuration(t, old.FirstDetectedAt, store.recorded[0].FirstDetectedAt, time.Second,
		"the new finding's age continues from the old one's")

	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshImageVulnArgs]{}))
	require.Equal(t, 1, carrier.carried, "a recorded pair is never carried twice")
	require.WithinDuration(t, old.FirstDetectedAt, store.recorded[1].FirstDetectedAt, time.Second,
		"a re-observation keeps the seeded age")
}

func TestImageVulnWorker_FailedRecordDoesNotSupersede(t *testing.T) {
	old := pkgFinding(rekeyCheck, legacyBrotli)
	fresh := pkgFinding(rekeyCheck, qualifiedBrotli)
	store := &fakeFindingStore{list: []finding.Finding{old}, recordErr: errors.New("clickhouse unavailable")}
	carrier := newFakeSupersessionStore(map[string]map[string]string{old.ID: humanState()})
	images := &fakeImageStore{imgs: []asset.Asset{{ID: "image/sha256:aaa", Type: "container_image", Metadata: map[string]string{"image_id": "sha256:aaa", "image_ref": "registry.example/app:1"}}}}
	scanner := &fakeImageScanner{byDigest: map[string]imagevuln.Result{"sha256:aaa": {Findings: []finding.Finding{fresh}}}}
	w := &ImageVulnWorker{scanner: scanner, images: images, assets: &fakeIngester{}, findings: store,
		rekey: rekeyCarry{carrier: carrier, findings: store}}
	_ = w.Work(context.Background(), &river.Job[RefreshImageVulnArgs]{})
	require.Empty(t, carrier.recorded)
	require.Empty(t, carrier.state[fresh.ID])
}

// One node two releases shared splits into one finding per release, and each
// inherits the state. A predecessor that was never recorded carries nothing:
// no state is invented, and the new finding is marked so it is never looked
// up again.
func TestRekeyCarry_SplitNodeAndUnknownPredecessor(t *testing.T) {
	old := pkgFinding(rekeyCheck, legacyBrotli)
	deb12 := pkgFinding(rekeyCheck, qualifiedBrotli)
	deb11 := pkgFinding(rekeyCheck, "pkg:deb/debian/libbrotli1@1.0.9-2+deb12u1?distro=debian-11")
	orphan := pkgFinding(rekeyCheck, "pkg:deb/debian/curl@7.88.1-10+deb12u5?distro=debian-12")
	language := pkgFinding(rekeyCheck, "pkg:npm/lodash@4.17.21")
	reads := &countingByIDs{store: &fakeFindingStore{list: []finding.Finding{old}}}
	carrier := newFakeSupersessionStore(map[string]map[string]string{old.ID: humanState()})
	c := rekeyCarry{carrier: carrier, findings: reads}

	c.carry(context.Background(), []finding.Finding{deb12, deb11, orphan, language})()
	require.Equal(t, humanState(), carrier.state[deb12.ID])
	require.Equal(t, humanState(), carrier.state[deb11.ID])
	require.Empty(t, carrier.state[orphan.ID], "no predecessor was recorded: nothing to carry")
	require.ElementsMatch(t, []string{deb11.ID, deb12.ID}, carrier.supersededBy(old.ID))
	require.True(t, carrier.checked[orphan.ID])
	require.Equal(t, 1, reads.calls)

	c.carry(context.Background(), []finding.Finding{deb12, deb11, orphan, language})()
	require.Equal(t, 1, reads.calls, "carried and marked findings cost no predecessor read")
}

// A failed carry never blocks the record: the finding is recorded without the
// state, counted, and the pair stays unrecorded so the next record carries it.
func TestRekeyCarry_FailureDoesNotBlockTheRecord(t *testing.T) {
	old := pkgFinding(rekeyCheck, legacyBrotli)
	fresh := pkgFinding(rekeyCheck, qualifiedBrotli)
	store := &fakeFindingStore{list: []finding.Finding{old}}
	carrier := newFakeSupersessionStore(map[string]map[string]string{old.ID: humanState()})
	carrier.failNew[fresh.ID] = true
	metrics := &fakeRekeyMetrics{}
	images := &fakeImageStore{imgs: []asset.Asset{
		{ID: "image/sha256:aaa", Type: "container_image", Metadata: map[string]string{"image_id": "sha256:aaa", "image_ref": "registry.example/app:1"}},
	}}
	scanner := &fakeImageScanner{byDigest: map[string]imagevuln.Result{"sha256:aaa": {Findings: []finding.Finding{fresh}}}}
	w := &ImageVulnWorker{scanner: scanner, images: images, assets: &fakeIngester{}, findings: store,
		rekey: rekeyCarry{carrier: carrier, findings: store, metrics: metrics}}

	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshImageVulnArgs]{}))
	require.Len(t, store.recorded, 1, "the finding is recorded though its carry failed")
	require.Equal(t, 1, metrics.counts["failed"])
	require.Empty(t, carrier.supersededBy(old.ID))

	delete(carrier.failNew, fresh.ID)
	rekeyCarry{carrier: carrier, findings: store}.carry(context.Background(), []finding.Finding{fresh})()
	require.Equal(t, humanState(), carrier.state[fresh.ID], "the next record carries it")

	carrier.lookupErr = errors.New("postgres unavailable")
	rekeyCarry{carrier: carrier, findings: store}.carry(context.Background(), []finding.Finding{fresh})()
	require.NotPanics(t, func() { rekeyCarry{}.carry(context.Background(), []finding.Finding{fresh})() }, "unwired carries nothing")
}

type fakeRekeyMetrics struct{ counts map[string]int }

func (m *fakeRekeyMetrics) ObserveRekeyCarry(outcome string, n int) {
	if m.counts == nil {
		m.counts = map[string]int{}
	}
	m.counts[outcome] += n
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
		// The release-scoped finding is raised again this run.
		querier: &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{
			{Ecosystem: "Debian:12", Name: "brotli", Version: "1.0.9-2+deb12u1"}: {{ID: rekeyCheck, Severity: finding.SeverityHigh}},
		}},
		assets:     &fakePackageStore{assets: []asset.Asset{live}},
		findings:   store,
		departures: goneEvidence(legacyBrotli).readers(),
		// The record path finds no predecessor here (noFindings), so only the
		// reconcile sweep can carry the state.
		rekey: rekeyCarry{carrier: carrier, findings: noFindings{}},
	}

	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
	require.Equal(t, humanState(), carrier.state[fresh.ID])
	require.Equal(t, []string{fresh.ID}, carrier.supersededBy(old.ID))
	require.Equal(t, finding.ReasonWithdrawn, store.reasons[old.ID], "the predecessor is withdrawn, its link naming the new id")
	require.NotContains(t, store.reasons, fresh.ID)

	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
	require.Equal(t, 1, carrier.carried, "running it twice is a no-op")
}

// A predecessor is never withdrawn before its successor stands: not while the
// open successor finding's carry is unrecorded, and not while the successor
// node's advisories were not read in full this run. It stays open, neither
// withdrawn nor resource_gone.
func TestOSVWorker_PredecessorHeldUntilItsSuccessorStands(t *testing.T) {
	for _, tc := range []struct {
		name       string
		failCarry  bool
		incomplete bool
	}{
		{"carry failed", true, false},
		{"successor node not read in full", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := pkgFinding(rekeyCheck, legacyBrotli)
			old.LastRecordedAt = lapsedAt
			fresh := pkgFinding(rekeyCheck, qualifiedBrotli)
			fresh.LastRecordedAt = lapsedAt
			store := &fakeFindingStore{list: []finding.Finding{old, fresh}}
			carrier := newFakeSupersessionStore(map[string]map[string]string{old.ID: humanState()})
			if tc.failCarry {
				carrier.failNew[fresh.ID] = true
			}
			live := pkgAsset(qualifiedBrotli, "Debian:12", "libbrotli1", "1.0.9-2+deb12u1")
			live.Metadata["source_package"] = "brotli"
			brotli := osv.Package{Ecosystem: "Debian:12", Name: "brotli", Version: "1.0.9-2+deb12u1"}
			q := &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{brotli: {{ID: rekeyCheck, Severity: finding.SeverityHigh}}}}
			if tc.incomplete {
				q.incomplete = map[osv.Package]bool{brotli: true}
			}
			w := &OSVWorker{querier: q, assets: &fakePackageStore{assets: []asset.Asset{live}}, findings: store,
				departures: goneEvidence(legacyBrotli).readers(), rekey: rekeyCarry{carrier: carrier, findings: store}}
			require.NoError(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
			require.NotContains(t, store.reasons, old.ID, "the predecessor stays open")
		})
	}
}

// noFindings is a by-id read that finds nothing.
type noFindings struct{}

func (noFindings) ByIDs(context.Context, []string) ([]finding.Finding, error) { return nil, nil }
