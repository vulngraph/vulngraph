package jobs

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/diskscan"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/distro"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	engine "github.com/vulngraph/vulngraph/internal/scanner/diskscan"
	"github.com/vulngraph/vulngraph/internal/scanner/diskscan/disktest"
)

// The tests built on this file push a disk image through the same code a
// deployment runs, with only the cloud reader and the advisory database
// replaced: the volume worker reads the image through the snapshot-reading
// interface (engine.Provider) and the real engine.ScanDisk, stores the result,
// the sync overlay stamps the VM, the OSV job matches its packages and the VM
// fleet job turns the match into a finding.

const (
	e2eVM     = "i-disk-e2e"
	e2eVolume = "vol-boot"
	// e2eVulnPackage is the dpkg package in the fixture disk that the fixture
	// advisory below names.
	e2eVulnPackage = "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?distro=debian-12"
)

// imageCloud serves one disk image as the only snapshot of any volume.
type imageCloud struct{ img []byte }

func (c imageCloud) Provider(DiskOptIns) engine.Provider { return imageProvider(c) }

func (imageCloud) Snapshotter(engine.OptIn) (engine.Snapshotter, error) {
	return nil, engine.ErrNotAuthorized
}
func (imageCloud) WaitCompleted(context.Context, engine.Snapshot) error       { return nil }
func (imageCloud) Release(context.Context, DiskOptIns, engine.Snapshot) error { return nil }

type imageProvider struct{ img []byte }

func (imageProvider) ListReusable(_ context.Context, vol engine.VolumeRef) ([]engine.Snapshot, error) {
	return []engine.Snapshot{{ID: "snap-e2e", Provider: "aws", Region: vol.Region, VolumeID: vol.VolumeID, CreatedAt: fakeNow.Add(-2 * time.Hour)}}, nil
}

func (p imageProvider) Open(context.Context, engine.Snapshot) (engine.BlockSource, error) {
	return &disktest.Mem{Data: p.img}, nil
}

func (imageProvider) Changed(context.Context, engine.Snapshot, engine.Snapshot) ([]engine.Extent, error) {
	return nil, engine.ErrNoDiff
}

type imageClouds struct{ img []byte }

func (c imageClouds) Seal(context.Context, string, string, time.Time) ([]byte, error) {
	return []byte("sealed"), nil
}

func (c imageClouds) Open(context.Context, string, string, []byte) (DiskScanAccess, error) {
	return DiskScanAccess{Role: "arn:disk-scan", OtherRoles: []string{"arn:collection"}, Cloud: imageCloud(c)}, nil
}

func (c imageClouds) Resolve(ctx context.Context, id string) (DiskScanAccess, error) {
	return c.Open(ctx, id, "", nil)
}

// debian12DiskImage reads the disk the scanner package's tests use: an MBR
// table and an ext4 filesystem written by a real mke2fs.
func debian12DiskImage(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "collect", "demo", "disk", "debian12-disk.img.gz"))
	require.NoError(t, err)
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	require.NoError(t, err)
	img, err := io.ReadAll(zr)
	require.NoError(t, err)
	return img
}

// fixtureAdvisories says the fixture disk's libssl3 is affected by one CVE. It
// stands in for the OSV database, which needs the network.
func fixtureAdvisories() *fakeOSVQuerier {
	return &fakeOSVQuerier{affected: map[osv.Package][]osv.Vuln{
		{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"}: {{
			ID: "DEBIAN-CVE-2024-0727", Aliases: []string{"CVE-2024-0727"},
			Summary: "PKCS12 decoding crashes with NULL fields", Severity: finding.SeverityMedium,
		}},
	}}
}

// pipelineOut is what each stage left behind for one disk.
type pipelineOut struct {
	// vm is the VM as the sync overlay stamped it.
	vm        asset.Asset
	assets    []asset.Asset
	edges     []asset.Edge
	volumes   []diskscan.VolumeResult
	queried   []osv.Package
	osv       []finding.Finding
	fleet     []finding.Finding
	apiAsset  diskscan.AssetResponse
	packageDB []diskscan.PackageSet
}

// runDiskImagePipeline reads img as the boot volume of one VM and follows the
// result to fleet findings. store is the disk-scan service the worker writes
// to and the sync overlay reads from; the connector must be enabled in it.
func runDiskImagePipeline(t *testing.T, store diskScanService, connectorID, runID string, img []byte) pipelineOut {
	t.Helper()
	ctx := context.Background()

	worker := &DiskScanVolumeWorker{
		svc: store, clouds: imageClouds{img: img}, advisory: distro.Sources{distro.SourceOSV: true},
		limits: testLimits(), now: clock,
	}
	job := &river.Job[DiskScanVolumeArgs]{
		JobRow: &rivertype.JobRow{Attempt: 1, MaxAttempts: 3},
		Args: DiskScanVolumeArgs{
			RunID: runID, AssetID: e2eVM, VolumeRef: e2eVolume, ConnectorID: connectorID, Provider: "aws",
			Region: "eu-west-1", Planned: 1, Sealed: []byte("sealed"),
		},
	}
	require.NoError(t, worker.Work(ctx, job))

	vm := noneVM()
	vm.ID, vm.Region, vm.AccountID, vm.LastSeen = e2eVM, "eu-west-1", "111122223333", time.Now()
	vm.Tags = map[string]string{}
	vm.Metadata["image_id"] = "ami-e2e"
	overlay := newInventoryOverlay(
		[]InventorySource{newDiskInventorySource(store, DefaultDiskScanLimits().ResultStaleAfter)},
		distro.Sources{distro.SourceOSV: true})
	overlay.now = func() time.Time { return fakeNow }
	overlay.sources[0].(*diskInventorySource).now = func() time.Time { return fakeNow }
	res := collect.Result{Assets: []asset.Asset{vm}}
	overlay.apply(ctx, connector.Connector{ID: connectorID}, &res)

	out := pipelineOut{vm: res.Assets[0], assets: res.Assets, edges: res.Edges}
	out.volumes, _ = store.ListVolumes(ctx, runID)
	out.packageDB, _ = store.Packages(ctx, []string{e2eVM})
	out.apiAsset = diskscan.BuildAsset(e2eVM, out.vm.Metadata[asset.MetaDiskScan], out.vm.Metadata[asset.MetaDiskScanGap], out.volumes)

	querier := fixtureAdvisories()
	findings := &fakeFindingStore{}
	osvWorker := &OSVWorker{querier: querier, assets: &fakePackageStore{assets: res.Assets}, findings: findings}
	require.NoError(t, osvWorker.Work(ctx, &river.Job[RefreshOSVArgs]{}))
	out.queried, out.osv = querier.queried, findings.recorded

	byResource := map[string][]finding.Finding{}
	for _, f := range findings.recorded {
		byResource[f.ResourceID] = append(byResource[f.ResourceID], f)
	}
	fleetFindings := &fakeVMVulnFindings{byResource: byResource}
	vmWorker := &VMVulnWorker{
		assets:   &fakeVMInventory{byType: map[string][]asset.Asset{"ec2_instance": {out.vm}}, edges: res.Edges},
		findings: fleetFindings,
	}
	require.NoError(t, vmWorker.Work(ctx, &river.Job[RefreshVMVulnArgs]{}))
	out.fleet = fleetFindings.recorded
	return out
}

// requireScannedDebianDisk asserts what the fixture disk must produce at every
// stage, for any store.
func requireScannedDebianDisk(t *testing.T, out pipelineOut) {
	t.Helper()

	// Stored result: known inventory with its four packages, no gap.
	require.Len(t, out.volumes, 1)
	vol := out.volumes[0]
	require.True(t, vol.InventoryKnown)
	require.True(t, vol.CVEMatchableKnown)
	require.Empty(t, vol.Gap)
	require.Equal(t, 4, vol.PackageCount)
	require.Equal(t, diskscan.SourceReused, vol.SnapshotSource)
	require.Equal(t, "snap-e2e", vol.SnapshotID)
	require.Len(t, out.packageDB, 1)
	require.Equal(t, "Debian:12", out.packageDB[0].Ecosystem)
	var stored []string
	for _, p := range out.packageDB[0].Packages {
		stored = append(stored, p.Name+"="+p.Version)
	}
	require.ElementsMatch(t, []string{
		"base-files=12.4+deb12u5", "bash=5.2.15-2+b2", "libssl3=3.0.11-1~deb12u2", "zlib1g=1:1.2.13.dfsg-1",
	}, stored)

	// The asset: scanned, inventory from the disk, and the same in the API shape.
	m := out.vm.Metadata
	require.Equal(t, asset.DiskScanScanned, m[asset.MetaDiskScan])
	require.Equal(t, asset.PackageInventoryDisk, m[asset.MetaPackageInventory])
	require.True(t, asset.PackageInventoryKnown(m))
	require.Equal(t, "true", m[asset.MetaPackageCVEMatchable])
	require.Equal(t, diskscan.AssetScanned, out.apiAsset.State)
	require.Len(t, out.apiAsset.Volumes, 1)
	require.True(t, out.apiAsset.Volumes[0].InventoryKnown)

	// The graph: one runs_package edge per package.
	require.Len(t, out.edges, 4)
	for _, e := range out.edges {
		require.Equal(t, e2eVM, e.SrcID)
		require.Equal(t, "runs_package", e.EdgeType)
	}

	// Matching asked the advisory source about the disk's packages by source name.
	require.ElementsMatch(t, []osv.Package{
		{Ecosystem: "Debian:12", Name: "base-files", Version: "12.4+deb12u5"},
		{Ecosystem: "Debian:12", Name: "bash", Version: "5.2.15-2"},
		{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"},
		{Ecosystem: "Debian:12", Name: "zlib", Version: "1:1.2.13.dfsg-1"},
	}, out.queried)
	require.Len(t, out.osv, 1)
	require.Equal(t, "CVE-2024-0727", out.osv[0].CheckID)
	require.Equal(t, e2eVulnPackage, out.osv[0].ResourceID)

	// One fleet finding on the VM, for that CVE.
	require.Len(t, out.fleet, 1)
	require.Equal(t, vmVulnSource, out.fleet[0].Source)
	require.Equal(t, "CVE-2024-0727", out.fleet[0].CheckID)
	require.Equal(t, e2eVM, out.fleet[0].ResourceID)
	require.Equal(t, "1", out.fleet[0].Metadata["affected_instances"])
}

// requireUnreadDisk asserts what an image the scanner could not read must
// produce: an unknown inventory with the gap, and no findings, which are not
// the same as no vulnerabilities.
func requireUnreadDisk(t *testing.T, out pipelineOut, gap string) {
	t.Helper()
	require.Len(t, out.volumes, 1)
	vol := out.volumes[0]
	require.False(t, vol.InventoryKnown)
	require.False(t, vol.CVEMatchableKnown)
	require.Equal(t, gap, vol.Gap)
	require.Zero(t, vol.PackageCount)
	require.Empty(t, out.packageDB, "an unread disk stores no package list")

	m := out.vm.Metadata
	require.Equal(t, asset.DiskScanNone, m[asset.MetaDiskScan])
	require.Equal(t, gap, m[asset.MetaDiskScanGap])
	require.False(t, asset.PackageInventoryKnown(m), "no inventory, so nothing may be said about its vulnerabilities")
	require.Equal(t, diskscan.AssetNone, out.apiAsset.State)
	require.Equal(t, gap, out.apiAsset.Gap)

	require.Empty(t, out.edges)
	require.Empty(t, out.queried, "there were no packages to match")
	require.Empty(t, out.osv)
	require.Empty(t, out.fleet)
}
