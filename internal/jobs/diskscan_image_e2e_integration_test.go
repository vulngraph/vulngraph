//go:build integration

package jobs

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/diskscan"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/scanner/diskscan/disktest"
)

type staticConnectors map[string]diskscan.ConnectorSettings

func (s staticConnectors) DiskScanSettings(_ context.Context, id string) (diskscan.ConnectorSettings, error) {
	c, ok := s[id]
	if !ok {
		return diskscan.ConnectorSettings{}, diskscan.ErrNotFound
	}
	return c, nil
}

func (s staticConnectors) DiskScanEnabled(context.Context) ([]diskscan.ConnectorSettings, error) {
	var out []diskscan.ConnectorSettings
	for _, c := range s {
		out = append(out, c)
	}
	return out, nil
}

// pgDiskScanService returns the real service over Postgres with one enabled
// connector and an open run. Every row it makes is removed when the test ends.
func pgDiskScanService(t *testing.T) (svc *diskscan.Service, connectorID, runID string) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires PostgreSQL")
	}
	ctx := context.Background()
	pool, err := db.NewPool(ctx, dsn, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	require.NoError(t, pool.QueryRow(ctx,
		`INSERT INTO connectors (type, name, config_enc) VALUES ('aws', $1, '\x00') RETURNING id`,
		"disk-image-e2e-"+time.Now().Format("150405.000000")).Scan(&connectorID))
	t.Cleanup(func() { removeDiskImageRows(pool, connectorID) })

	conns := staticConnectors{connectorID: {ConnectorID: connectorID, Type: "aws", Mode: diskscan.DiskScanModeExistingSnapshots}}
	svc = diskscan.NewService(diskscan.NewPGRepo(pool), conns)
	run, err := svc.StartRun(ctx, connectorID)
	require.NoError(t, err)
	require.Equal(t, diskscan.StatusRunning, run.Status)
	return svc, connectorID, run.ID
}

func removeDiskImageRows(pool *pgxpool.Pool, connectorID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _ = pool.Exec(ctx, "DELETE FROM disk_scan_packages WHERE asset_id = $1", e2eVM)
	_, _ = pool.Exec(ctx, "DELETE FROM connectors WHERE id = $1", connectorID)
}

func TestDiskScanImageEndToEnd_Postgres_ReadableDiskBecomesFleetFinding(t *testing.T) {
	svc, connectorID, runID := pgDiskScanService(t)
	out := runDiskImagePipeline(t, svc, connectorID, runID, debian12DiskImage(t))
	requireScannedDebianDisk(t, out)

	run, err := svc.GetRun(context.Background(), runID)
	require.NoError(t, err)
	require.Equal(t, diskscan.StatusSucceeded, run.Status, "the only planned volume reported, so the worker closed the run")
	require.Equal(t, diskscan.RunCounts{Volumes: 1, Scanned: 1}, run.Counts)
}

func TestDiskScanImageEndToEnd_Postgres_UnreadableDiskIsAGapNeverClean(t *testing.T) {
	luks := append([]byte("LUKS\xba\xbe\x00\x01"), make([]byte, 4096)...)
	svc, connectorID, runID := pgDiskScanService(t)
	out := runDiskImagePipeline(t, svc, connectorID, runID, disktest.MBRDisk(disktest.Part{Data: luks, MBRType: 0x83}))
	requireUnreadDisk(t, out, diskscan.GapEncryptedNoKey)

	run, err := svc.GetRun(context.Background(), runID)
	require.NoError(t, err)
	require.Equal(t, diskscan.StatusPartial, run.Status)
	require.Equal(t, diskscan.RunCounts{Volumes: 1, Gaps: 1}, run.Counts)
}
