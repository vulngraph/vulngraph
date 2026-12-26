package enrich

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type countedLineage struct {
	fakeLineage
	imageReads int
	imageIDs   int
	err        error
}

func (f *countedLineage) LineageSources(ctx context.Context, ids []string, typ string, limit int) ([]asset.Edge, bool, error) {
	if f.err != nil {
		return nil, false, f.err
	}
	if typ == "runs_image" {
		f.imageReads++
		f.imageIDs += len(ids)
	}
	return f.fakeLineage.LineageSources(ctx, ids, typ, limit)
}

func TestSupplyChainBatchesImagesAndDeduplicatesWorkloads(t *testing.T) {
	g := &countedLineage{fakeLineage: fakeLineage{into: map[string][]asset.Edge{}, from: map[string][]asset.Edge{}}}
	pkg := pkgFinding().ResourceID
	for i := range maxSupplyChainImages {
		img := fmt.Sprintf("image-%03d", i)
		g.into[pkg] = append(g.into[pkg], asset.Edge{SrcID: img, SrcType: "container_image", DstID: pkg, EdgeType: "runs_package"})
		g.into[img] = []asset.Edge{{SrcID: "shared-pod", DstID: img, EdgeType: "runs_image"}}
		if i == maxSupplyChainImages-1 {
			g.into[img] = append(g.into[img], asset.Edge{SrcID: "public-pod", DstID: img, EdgeType: "runs_image"})
		}
	}
	g.from["public-pod"] = []asset.Edge{{SrcID: "public-pod", DstID: "internet", EdgeType: "exposed_to_internet"}}
	deployed, exposed, truncated, err := (SupplyChainExposure{Graph: g}).PackageDeployExposure(context.Background(), pkg)
	require.NoError(t, err)
	require.True(t, deployed)
	require.True(t, exposed, "the last image's distinct workload must be visited")
	require.False(t, truncated, "duplicate shared workloads must not consume the cap")
	require.Equal(t, 1, g.imageReads)
	require.Equal(t, maxSupplyChainImages, g.imageIDs)
	g.err = context.DeadlineExceeded
	_, _, _, err = (SupplyChainExposure{Graph: g}).PackageDeployExposure(context.Background(), pkg)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// countedFleets counts the fleet listings a page makes. It is a pointer, so
// the page memo shares its answers as it does finding.Service's.
type countedFleets struct {
	fakeFleetLister
	mu     sync.Mutex
	calls  int
	checks [][]string
}

func (c *countedFleets) OpenByChecks(ctx context.Context, source string, checks, keys []string) (map[string]finding.CheckListing, error) {
	c.mu.Lock()
	c.calls++
	c.checks = append(c.checks, slices.Clone(checks))
	c.mu.Unlock()
	return c.fakeFleetLister.OpenByChecks(ctx, source, checks, keys)
}

// fleetPage is n package findings on distinct packages, each with its own
// CVE. Even ones run only on a VM and are covered by a fleet finding; odd
// ones also run in an image, so no fleet can carry them.
func fleetPage(n int) ([]finding.Finding, fakeLineage, []finding.Finding, []string) {
	g := fakeLineage{into: map[string][]asset.Edge{}, from: map[string][]asset.Edge{}}
	var rows, fleets []finding.Finding
	var vmOnly []string
	for i := range n {
		purl := fmt.Sprintf("pkg:deb/ubuntu/lib%03d@1", i)
		f := finding.Finding{ID: fmt.Sprintf("pkg-%03d", i), Source: "supply_chain", Type: "vulnerability", ResourceType: "package",
			ResourceID: purl, CheckID: fmt.Sprintf("CVE-2026-%05d", i), Severity: finding.SeverityHigh}
		rows = append(rows, f)
		g.into[purl] = []asset.Edge{{SrcID: fmt.Sprintf("i-%03d", i), SrcType: "ec2_instance", DstID: purl, EdgeType: "runs_package"}}
		if i%2 == 1 {
			g.into[purl] = append(g.into[purl], asset.Edge{SrcID: "img", SrcType: "container_image", DstID: purl, EdgeType: "runs_package"})
			continue
		}
		vmOnly = append(vmOnly, f.CheckID)
		fleets = append(fleets, finding.Finding{ID: "fleet-" + f.ID, Source: vmVulnSource, CheckID: f.CheckID, ScoreBand: string(BandHigh),
			Metadata: map[string]string{"package_finding_id": f.ID, "affected_instances": "1"}})
	}
	return rows, g, fleets, vmOnly
}

// However many package findings a page holds, it lists their fleets in one
// narrow read, for the CVEs whose package only VMs run, and scores exactly
// as each finding listing its own CVE would.
func TestEnrichBatch_FleetListingsAreOneReadPerPage(t *testing.T) {
	for _, n := range []int{1, 10, MaxBatchFindings} {
		rows, g, fleets, vmOnly := fleetPage(n)
		counted := &countedFleets{fakeFleetLister: fakeFleetLister{findings: fleets}}
		sc := SupplyChainExposure{Graph: g, Fleets: counted}
		scores, err := NewService(&fakeFindingWriter{}, &batchSignalFake{}, []Source{BaseSeverity{}, sc}).EnrichBatch(context.Background(), rows)
		require.NoError(t, err)
		require.Equal(t, 1, counted.calls, "page of %d: one fleet listing", n)
		require.Equal(t, [][]string{vmOnly}, counted.checks, "page of %d: only the VM-only packages' CVEs", n)

		for i, f := range rows {
			want, _, err := SupplyChainExposure{Graph: g, Fleets: fakeFleetLister{findings: fleets}}.Evaluate(context.Background(), f)
			require.NoError(t, err)
			got := factorOf(scores[i], sc.Name())
			require.Equal(t, want.RootCause, got.RootCause, "finding %s", f.ID)
			require.Equal(t, i%2 == 0, got.RootCause, "finding %s: the fleet carries only the VM-only package", f.ID)
		}
	}
}

// A failed page listing is every one of its CVEs' answer: those findings'
// exposure is unmeasured, never "no fleet", and nobody retries it alone.
func TestEnrichBatch_FailedFleetListingIsUnmeasured(t *testing.T) {
	rows, g, _, _ := fleetPage(4)
	counted := &countedFleets{fakeFleetLister: fakeFleetLister{err: context.DeadlineExceeded}}
	sc := SupplyChainExposure{Graph: g, Fleets: counted}
	scores, err := NewService(&fakeFindingWriter{}, &batchSignalFake{}, []Source{BaseSeverity{}, sc}).EnrichBatch(context.Background(), rows)
	require.NoError(t, err)
	require.Equal(t, 1, counted.calls, "the page's failure is not retried per finding")
	for i, s := range scores {
		require.Equal(t, i%2 == 0, slices.Contains(s.Unmeasured, sc.Name()), "finding %s", rows[i].ID)
	}
}

func factorOf(s Score, source string) Factor {
	for _, f := range s.Factors {
		if f.Source == source {
			return f
		}
	}
	return Factor{}
}

func TestSupplyChainPossibleExposureIsNotConfirmed(t *testing.T) {
	g := fakeLineage{from: map[string][]asset.Edge{"vm": {{SrcID: "vm", DstID: "internet", EdgeType: "exposed_to_internet", Properties: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}}}}}
	exposed, unknown, err := (SupplyChainExposure{Graph: g}).workloadExposure(context.Background(), []string{"vm"})
	require.NoError(t, err)
	require.False(t, exposed)
	require.True(t, unknown)
}

func TestTruncatedRunnersCannotSuppressPackageAlert(t *testing.T) {
	pkg := pkgFinding()
	g := manyVMs(pkg.ResourceID, maxSupplyChainImages+maxSupplyChainVMs+1)
	s := SupplyChainExposure{Graph: g, Fleets: fakeFleetLister{}}
	r, err := s.runnersOf(context.Background(), pkg.ResourceID)
	require.NoError(t, err)
	require.True(t, r.truncated)
	canonical, _, err := s.fleetCovers(context.Background(), pkg, r)
	require.NoError(t, err)
	require.False(t, canonical)
	carrier, err := s.AlertCarrier(context.Background(), pkg, BandPage)
	require.NoError(t, err)
	require.Empty(t, carrier)
}
