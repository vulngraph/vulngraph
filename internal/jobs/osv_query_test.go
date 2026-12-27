package jobs

import (
	"context"
	"errors"
	"testing"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// partedOSVQuerier answers one package per part, as osv.Client.QueryEach does
// for a pass larger than its pair budget; failAt fails the part at that index.
type partedOSVQuerier struct {
	fakeOSVQuerier
	failAt int
	parts  int
}

func (f *partedOSVQuerier) QueryEach(_ context.Context, pkgs []osv.Package, fn func(osv.Part) error) error {
	for _, p := range pkgs {
		f.parts++
		if f.parts == f.failAt {
			return errors.New("work deferred")
		}
		part := osv.Part{Packages: []osv.Package{p}, Affected: map[osv.Package][]osv.Vuln{}, Incomplete: map[osv.Package]bool{}}
		if v, ok := f.affected[p]; ok {
			part.Affected[p] = v
		}
		if f.incomplete[p] {
			part.Incomplete[p] = true
		}
		if err := fn(part); err != nil {
			return err
		}
	}
	return nil
}

// A pass answered part by part reconciles and stamps on the whole pass: a
// finding recorded in an earlier part stays open, a package incomplete in any
// part is neither reconciled nor stamped, and a fully-read package that lost
// its advisory resolves fixed.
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
