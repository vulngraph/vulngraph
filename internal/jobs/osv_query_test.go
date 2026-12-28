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
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// partedOSVQuerier answers package by package, as osv.Client.QueryEach does,
// and fails before the answer at index failAt (1-based; 0 never).
type partedOSVQuerier struct {
	fakeOSVQuerier
	failAt int
	parts  int
}

func (f *partedOSVQuerier) QueryEach(_ context.Context, pkgs []osv.Package, _ time.Time, fn func(osv.Answer) error) error {
	for _, p := range pkgs {
		f.parts++
		if f.parts == f.failAt {
			return errors.New("work deferred")
		}
		if err := fn(osv.Answer{Package: p, Vulns: f.affected[p], Incomplete: f.incomplete[p]}); err != nil {
			return err
		}
	}
	return nil
}

func TestOSVWorker_RecordFailureDoesNotSupersede(t *testing.T) {
	p := osv.Package{Ecosystem: "Debian:12", Name: "libbrotli1", Version: "1.0.9-2+deb12u1"}
	old := pkgFinding(rekeyCheck, legacyBrotli)
	store := &fakeFindingStore{list: []finding.Finding{old}, recordErr: errors.New("clickhouse unavailable")}
	carrier := newFakeSupersessionStore(map[string]map[string]string{old.ID: humanState()})
	reads := &countingByIDs{store: store}
	w := &OSVWorker{querier: &partedOSVQuerier{fakeOSVQuerier: fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{
		p: {{ID: "GHSA-test", Aliases: []string{rekeyCheck}}},
	}}}, findings: store, rekey: rekeyCarry{carrier: carrier, findings: reads}}
	_, err := w.queryAndRecord(t.Context(), []osv.Package{p}, time.Time{}, map[osv.Package][]string{p: {qualifiedBrotli}}, nil, nil)
	require.ErrorContains(t, err, "clickhouse unavailable")
	require.Equal(t, 1, reads.calls)
	require.Empty(t, carrier.recorded)
}

// A pass answered package by package reconciles and stamps on the whole pass:
// a finding recorded for an earlier package stays open, an incomplete package
// is neither reconciled nor stamped, and a fully-read package that lost its
// advisory resolves fixed.
func TestOSVWorker_PartedPassReconcilesTheWholePass(t *testing.T) {
	a := osv.Package{Ecosystem: "npm", Name: "a", Version: "1.0.0"}
	b := osv.Package{Ecosystem: "npm", Name: "b", Version: "1.0.0"}
	c := osv.Package{Ecosystem: "npm", Name: "c", Version: "1.0.0"}
	purl := func(p osv.Package) string { return "pkg:npm/" + p.Name + "@" + p.Version }
	openOn := func(p osv.Package) finding.Finding {
		return finding.Finding{ID: dbutil.DeterministicID("CVE-2026-0001", purl(p)), Source: "supply_chain",
			ResourceType: "package", ResourceID: purl(p), CheckID: "CVE-2026-0001"}
	}
	inventory := &fakePackageStore{assets: []asset.Asset{
		pkgAsset(purl(a), "npm", "a", "1.0.0"), pkgAsset(purl(b), "npm", "b", "1.0.0"), pkgAsset(purl(c), "npm", "c", "1.0.0"),
	}}
	answers := fakeOSVQuerier{
		affected:   map[osv.Package][]osv.Vuln{a: {{ID: "GHSA-a", Aliases: []string{"CVE-2026-0001"}}}},
		incomplete: map[osv.Package]bool{b: true},
	}

	t.Run("complete pass", func(t *testing.T) {
		store := &fakeFindingStore{list: []finding.Finding{openOn(a), openOn(b), openOn(c)}}
		stamps := &fakeScannedStore{}
		q := &partedOSVQuerier{fakeOSVQuerier: answers}
		w := &OSVWorker{querier: q, assets: inventory, findings: store, scanned: stamps}

		require.NoError(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
		require.Equal(t, 3, q.parts)
		require.Len(t, store.recorded, 1)
		require.Equal(t, openOn(a).ID, store.recorded[0].ID)
		require.Len(t, store.resolved, 1, "only c, read in full with nothing found, resolves")
		require.Equal(t, openOn(c).ID, store.resolved[0].ID)
		require.ElementsMatch(t, []string{"a", "c"}, stamps.marked, "b was incomplete: not stamped")
	})

	t.Run("pass ended part-way", func(t *testing.T) {
		store := &fakeFindingStore{list: []finding.Finding{openOn(a), openOn(b), openOn(c)}}
		stamps := &fakeScannedStore{}
		w := &OSVWorker{querier: &partedOSVQuerier{fakeOSVQuerier: answers, failAt: 3}, assets: inventory, findings: store, scanned: stamps}

		require.ErrorContains(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}), "work deferred")
		require.Empty(t, store.resolved, "nothing is reconciled on a partial pass")
		require.Empty(t, stamps.marked, "nothing is stamped on a partial pass")
	})
}

// batchCountingStore records the size of every RecordObserved write.
type batchCountingStore struct {
	*fakeFindingStore
	batches []int
}

func (s *batchCountingStore) RecordObserved(ctx context.Context, fs []finding.Finding) error {
	s.batches = append(s.batches, len(fs))
	return s.fakeFindingStore.RecordObserved(ctx, fs)
}

// A kernel-sized package's findings are written in bounded batches as they
// are built, never held for the whole pass, and every id still reaches the
// reconcile: none of them is resolved as fixed.
func TestOSVWorker_WritesFindingsInBatches(t *testing.T) {
	const advisories = 2*osvFlushFindings + 10
	kernel := osv.Package{Ecosystem: "npm", Name: "big", Version: "1.0.0"}
	purl := "pkg:npm/big@1.0.0"
	var vulns []osv.Vuln
	var open []finding.Finding
	for i := range advisories {
		cve := fmt.Sprintf("CVE-2026-%05d", i)
		vulns = append(vulns, osv.Vuln{ID: fmt.Sprintf("GHSA-%05d", i), Aliases: []string{cve}})
		open = append(open, finding.Finding{ID: dbutil.DeterministicID(cve, purl), Source: "supply_chain",
			ResourceType: "package", ResourceID: purl, CheckID: cve})
	}
	store := &batchCountingStore{fakeFindingStore: &fakeFindingStore{list: open}}
	stamps := &fakeScannedStore{}
	w := &OSVWorker{
		querier:  &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{kernel: vulns}},
		assets:   &fakePackageStore{assets: []asset.Asset{pkgAsset(purl, "npm", "big", "1.0.0")}},
		findings: store,
		scanned:  stamps,
	}
	require.NoError(t, w.Work(context.Background(), &river.Job[RefreshOSVArgs]{}))
	require.Equal(t, []int{osvFlushFindings, osvFlushFindings, 10}, store.batches)
	require.Empty(t, store.resolved, "every recorded id reaches the reconcile")
	require.Equal(t, []string{"big"}, stamps.marked)
}
