package jobs

import (
	"context"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/diskscan"
	"github.com/vulngraph/vulngraph/internal/collect/demo"
	"github.com/vulngraph/vulngraph/internal/distro"
	engine "github.com/vulngraph/vulngraph/internal/scanner/diskscan"
)

// demoCloud is what the demo connector's disk-scan access resolves to in
// cmd/graph: the bundled-image provider, no principal, no snapshotter.
type demoCloud struct{}

func (demoCloud) Provider(DiskOptIns) engine.Provider { return demo.NewDiskProvider() }
func (demoCloud) Snapshotter(engine.OptIn) (engine.Snapshotter, error) {
	return nil, engine.ErrNotAuthorized
}
func (demoCloud) WaitCompleted(context.Context, engine.Snapshot) error       { return nil }
func (demoCloud) Release(context.Context, DiskOptIns, engine.Snapshot) error { return nil }

type demoClouds struct{}

func (demoClouds) Seal(context.Context, string, string, time.Time) ([]byte, error) {
	return []byte("sealed"), nil
}

func (demoClouds) Open(context.Context, string, string, []byte) (DiskScanAccess, error) {
	return DiskScanAccess{Cloud: demoCloud{}}, nil
}

func (c demoClouds) Resolve(ctx context.Context, id string) (DiskScanAccess, error) {
	return c.Open(ctx, id, "", nil)
}

func demoVolumeJob(volume string) *river.Job[DiskScanVolumeArgs] {
	return &river.Job[DiskScanVolumeArgs]{
		JobRow: &rivertype.JobRow{Attempt: 1, MaxAttempts: 3},
		Args: DiskScanVolumeArgs{
			RunID: "run-demo", AssetID: "vm-" + volume, VolumeRef: volume, ConnectorID: "c-demo", Provider: "demo",
			Region: "us-east-1", Planned: 1, Sealed: []byte("sealed"),
		},
	}
}

// The job picks the bundled-image source by the connector's provider name.
func TestDemoDisk_ProviderNameMatchesTheSourceRule(t *testing.T) {
	require.Equal(t, diskscan.ProviderDemo, demo.DiskProviderName)
}

// The real volume job and scanner read the bundled images; only the block
// source is local.
func TestDemoDisk_VolumeJobReadsTheBundledImages(t *testing.T) {
	tests := []struct {
		volume string
		known  bool
		gap    string
		count  int
	}{
		{demo.DiskVolumeDebian, true, "", 4},
		{demo.DiskVolumeEncrypted, false, diskscan.GapEncryptedNoKey, 0},
		{"vol-0123456789abcdef0", false, diskscan.GapNoSnapshotAvailable, 0},
	}
	for _, tc := range tests {
		t.Run(tc.volume, func(t *testing.T) {
			svc := newFakeDiskSvc(diskscan.DiskScanModeExistingSnapshots)
			w := &DiskScanVolumeWorker{
				svc: svc, clouds: demoClouds{}, advisory: distro.Sources{distro.SourceOSV: true},
				limits: testLimits(), now: clock,
			}
			require.NoError(t, w.Work(context.Background(), demoVolumeJob(tc.volume)))

			require.Len(t, svc.recorded, 1)
			res := svc.recorded[0]
			require.Equal(t, tc.known, res.InventoryKnown)
			require.Equal(t, tc.gap, res.Gap)
			require.Equal(t, tc.count, res.PackageCount)
			if tc.known {
				require.Equal(t, diskscan.SourceBundledImage, res.SnapshotSource)
				require.NotContains(t, res.SnapshotID, "snap-", "a bundled image has no cloud snapshot id")
				require.True(t, res.CVEMatchableKnown)
				require.Len(t, svc.packages, 1)
				require.Equal(t, "Debian:12", svc.packages[0].Ecosystem)
			} else {
				require.Empty(t, svc.packages, "an unread disk stores no package list")
			}
		})
	}
}

// create_snapshots is not offered for the demo; if a row ever held it, the demo
// has no principal, so the job still creates nothing.
func TestDemoDisk_CreateModeNeverCreates(t *testing.T) {
	svc := newFakeDiskSvc(diskscan.DiskScanModeCreateSnapshots)
	w := &DiskScanVolumeWorker{svc: svc, clouds: demoClouds{}, limits: testLimits(), now: clock}
	require.NoError(t, w.Work(context.Background(), demoVolumeJob("vol-0123456789abcdef0")))
	require.Len(t, svc.recorded, 1)
	require.Equal(t, diskscan.GapNotEnabled, svc.recorded[0].Gap)
	require.Empty(t, svc.intents)
}

func TestDemoDisk_PlanTargetsTheDemoConnectorsInstances(t *testing.T) {
	svc := newFakeDiskSvc(diskscan.DiskScanModeExistingSnapshots)
	svc.enabled = []diskscan.ConnectorSettings{{ConnectorID: "c-demo", Type: "demo", Mode: diskscan.DiskScanModeExistingSnapshots}}
	assets := fakeAssets{byType: map[string][]asset.Asset{"ec2_instance": {
		vmAsset("i-web", demo.DiskVolumeDebian, "c-demo", nil),
		vmAsset("i-batch", demo.DiskVolumeEncrypted, "c-demo", nil),
		vmAsset("i-other-connector", "vol-1", "c-aws", nil),
	}}}
	ins := &fakeDiskInserter{}
	w := &DiskScanPlanWorker{svc: svc, assets: assets, clouds: &fakeClouds{}, inserts: ins, limits: testLimits(), now: clock}

	require.NoError(t, w.Work(context.Background(), &river.Job[DiskScanPlanArgs]{}))

	var got []string
	for _, p := range ins.params {
		a := p.Args.(DiskScanVolumeArgs)
		require.Equal(t, "demo", a.Provider)
		got = append(got, a.AssetID+"="+a.VolumeRef)
	}
	require.ElementsMatch(t, []string{"i-web=" + demo.DiskVolumeDebian, "i-batch=" + demo.DiskVolumeEncrypted}, got)
}
