//go:build integration

package asset_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/loadset"
	"github.com/vulngraph/vulngraph/internal/app/loadset/loadsettest"
	"github.com/vulngraph/vulngraph/internal/db"
)

// An identical finding-risk generation is not rewritten, the active generation
// stays readable across the skips, and an older overlapping run cannot replace
// it. Runs against real ClickHouse because "active" is decided by its readers.
func TestFindingRiskSkipKeepsTheActiveGeneration(t *testing.T) {
	if os.Getenv("PERF_ENVELOPE_ISOLATED") != "1" {
		t.Skip("isolated derivation replay")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("PERF_APP_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	defer ch.Close()
	repo := asset.NewCHRepo(ch)
	marker := loadset.NewService(loadsettest.NewRepo())
	svc := asset.NewService(repo).WithLoadSetMarker(marker)

	generations := func() uint64 {
		var n uint64
		require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
			for rows.Next() {
				if err := rows.Scan(&n); err != nil {
					return err
				}
			}
			return rows.Err()
		}, `SELECT uniqExact(generation) FROM asset_finding_risk WHERE id = '' AND pinned = 1`))
		return n
	}
	version := func() time.Time {
		v, err := repo.BeginDerivedUpdate(ctx)
		require.NoError(t, err)
		return v
	}
	scores := map[string]uint8{"risk-skip-a": 70, "risk-skip-b": 40}

	olderOverlapping := version()
	require.NoError(t, svc.PublishFindingRisk(ctx, version(), scores))
	active, err := repo.ActiveFindingRiskDigest(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, active)
	before := generations()
	state, err := marker.State(ctx)
	require.NoError(t, err)

	require.NoError(t, svc.PublishFindingRisk(ctx, version(), scores))
	require.Equal(t, before, generations(), "an identical generation must not be rewritten")
	after, err := marker.State(ctx)
	require.NoError(t, err)
	require.Equal(t, state, after)

	// A run that took its source version before the first publication and
	// computed different scores must not become the active generation.
	require.NoError(t, svc.PublishFindingRisk(ctx, olderOverlapping, map[string]uint8{"risk-skip-a": 5}))
	still, err := repo.ActiveFindingRiskDigest(ctx)
	require.NoError(t, err)
	require.Equal(t, active, still)

	require.NoError(t, svc.PublishFindingRisk(ctx, version(), map[string]uint8{"risk-skip-a": 71}))
	changed, err := repo.ActiveFindingRiskDigest(ctx)
	require.NoError(t, err)
	require.NotEqual(t, active, changed)
}
