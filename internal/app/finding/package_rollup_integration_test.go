//go:build integration

package finding_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/db"
)

// TestPackageRollup_AgainstClickHouse rolls package findings up to an image and
// a VM through the real queries: only open findings on fresh runs_package edges
// count, a finding that moved to another resource does not, the newest
// severity wins, and ids past one batch are summed, not dropped.
func TestPackageRollup_AgainstClickHouse(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("TEST_CLICKHOUSE_URL must name an isolated migrated database")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, dsn, 4)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })

	p := "rollup-" + uuid.NewString()
	t.Cleanup(func() {
		bg := context.Background()
		_ = ch.Exec(bg, "ALTER TABLE findings DELETE WHERE startsWith(id,?) SETTINGS mutations_sync=1", p)
		_ = ch.Exec(bg, "ALTER TABLE finding_enrichment DELETE WHERE startsWith(id,?) SETTINGS mutations_sync=1", p)
		_ = ch.Exec(bg, "ALTER TABLE assets DELETE WHERE startsWith(id,?) SETTINGS mutations_sync=1", p)
		_ = ch.Exec(bg, "ALTER TABLE graph_edges DELETE WHERE startsWith(src_id,?) OR startsWith(dst_id,?) SETTINGS mutations_sync=1", p, p)
	})

	now := time.Now().Truncate(time.Second)
	clock := now
	repo := finding.NewCHRepo(ch, finding.WithClock(func() time.Time { return clock }))
	assets := asset.NewCHRepo(ch)
	svc := finding.NewPackageRollupService(asset.NewService(assets), repo)

	image, vm, otherImage := p+"-image", p+"-vm", p+"-image-other"
	p1, p2, p3 := "pkg:deb/"+p+"/one@1.0", "pkg:deb/"+p+"/two@1.0", "pkg:deb/"+p+"/stale@1.0"
	require.NoError(t, assets.UpsertAssets(ctx, []asset.Asset{
		{ID: image, Name: "registry.example/app:1.0", Type: "container_image", AccountID: "111122223333", LastSeen: now},
		{ID: otherImage, Name: "registry.example/other:1.0", Type: "container_image", AccountID: "444455556666", LastSeen: now},
		{ID: vm, Name: "web-1", Type: "ec2_instance", AccountID: "111122223333", LastSeen: now,
			Metadata: map[string]string{asset.MetaPackageInventory: asset.PackageInventorySSM, asset.MetaPackageCVEMatchable: "true"}},
		{ID: p1, Name: "one", Type: "package", LastSeen: now},
		{ID: p2, Name: "two", Type: "package", LastSeen: now},
		{ID: p3, Name: "stale", Type: "package", LastSeen: now},
	}))
	require.NoError(t, assets.UpsertEdges(ctx, []asset.Edge{
		{SrcID: image, SrcType: "container_image", DstID: p1, DstType: "package", EdgeType: "runs_package"},
		{SrcID: image, SrcType: "container_image", DstID: p2, DstType: "package", EdgeType: "runs_package"},
		{SrcID: vm, SrcType: "ec2_instance", DstID: p1, DstType: "package", EdgeType: "runs_package"},
	}))
	require.NoError(t, ch.Exec(ctx, `INSERT INTO graph_edges (src_id,src_type,dst_id,dst_type,edge_type,synced_at)
 VALUES (?,'container_image',?,'package','runs_package',now()-INTERVAL 3 DAY)`, image, p3))

	mk := func(id, pkg string, sev finding.Severity) finding.Finding {
		return finding.Finding{
			ID: p + "-" + id, Source: "supply_chain", Type: "vulnerability", Severity: sev, Title: "CVE " + id,
			ResourceType: "package", ResourceID: pkg, CheckID: "CVE-2026-" + id, DetectedAt: now,
			Metadata: map[string]string{"package": "one", "version": "1.0", "fixed_version": "1.1"},
		}
	}
	f1 := mk("1", p1, finding.SeverityCritical)
	f2 := mk("2", p1, finding.SeverityLow) // raised to high by a later observation
	f3 := mk("3", p2, finding.SeverityMedium)
	f4 := mk("4", p3, finding.SeverityCritical) // on a package the image no longer runs
	f5 := mk("5", p1, finding.SeverityHigh)     // resolved
	f6 := mk("6", p2, finding.SeverityHigh)     // never enriched
	f7 := mk("7", p1, finding.SeverityCritical) // later observed on another package
	f8 := mk("8", p1, finding.SeverityCritical) // alert-only: feeds no risk
	f8.Source = finding.AlertOnlySource
	require.NoError(t, repo.Upsert(ctx, []finding.Finding{f1, f2, f3, f4, f5, f6, f7, f8}))
	clock = now.Add(time.Second)
	f2.Severity = finding.SeverityHigh
	f5.ResolvedAt = clock
	f7.ResourceID = "pkg:deb/" + p + "/elsewhere@1.0"
	require.NoError(t, repo.Upsert(ctx, []finding.Finding{f2, f5, f7}))
	require.NoError(t, repo.UpsertEnrichment(ctx, []finding.Enrichment{
		{ID: f1.ID, Score: 92, ScoreBand: "page", KnownExploited: true, EnrichedAt: now},
		{ID: f2.ID, Score: 60, ScoreBand: "high", EnrichedAt: now},
		{ID: f3.ID, Score: 30, ScoreBand: "monitor", EnrichedAt: now},
		{ID: f4.ID, Score: 99, KnownExploited: true, EnrichedAt: now},
		{ID: f5.ID, Score: 80, EnrichedAt: now},
		{ID: f7.ID, Score: 95, KnownExploited: true, EnrichedAt: now},
		{ID: f8.ID, Score: 97, KnownExploited: true, EnrichedAt: now},
	}))

	got, err := svc.OnPackagesOf(ctx, image, nil, 2)
	require.NoError(t, err)
	require.Equal(t, 4, got.Total, "f1, f2, f3, f6: not the stale package's f4, the resolved f5, the moved f7 or the alert-only f8")
	require.Equal(t, 1, got.KEV)
	require.Equal(t, 1, got.Unscored)
	require.Equal(t, uint8(92), got.MaxScore)
	require.Equal(t, "page", got.MaxScoreBand)
	require.Equal(t, map[finding.Severity]int{finding.SeverityCritical: 1, finding.SeverityHigh: 2, finding.SeverityMedium: 1}, got.BySeverity,
		"the newest observation's severity counts")
	require.False(t, got.AtLeast())
	require.Len(t, got.Top, 2)
	require.Equal(t, f1.ID, got.Top[0].ID)
	require.Equal(t, f2.ID, got.Top[1].ID)
	require.Equal(t, "1.1", got.Top[0].Metadata["fixed_version"])

	vmRollup, err := svc.OnPackagesOf(ctx, vm, nil, 5)
	require.NoError(t, err)
	require.Equal(t, 2, vmRollup.Total, "f1 and f2 are on the one package the VM runs")
	require.True(t, vmRollup.InventoryKnown)
	require.False(t, vmRollup.AtLeast())

	_, err = svc.OnPackagesOf(ctx, image, []string{"444455556666"}, 5)
	require.ErrorIs(t, err, asset.ErrNotFound, "package findings are shared, so an image outside the scope reads like an absent one")
	scoped, err := svc.OnPackagesOf(ctx, image, []string{"111122223333"}, 5)
	require.NoError(t, err)
	require.Equal(t, 4, scoped.Total)

	// A partly matched image keeps its runs_package edges: its coverage finding
	// makes the counts a lower bound, and a resolved one does not.
	cov := mk("cov", image, finding.SeverityLow)
	cov.ResourceType, cov.Type, cov.CheckID = "container_image", "coverage", finding.OSCoverageCheckID
	require.NoError(t, repo.Upsert(ctx, []finding.Finding{cov}))
	gapped, err := svc.OnPackagesOf(ctx, image, nil, 5)
	require.NoError(t, err)
	require.Equal(t, []string{finding.OSCoverageCheckID}, gapped.CoverageGaps)
	require.Equal(t, []string{finding.BoundCoverageGap}, gapped.LowerBounds())
	require.Equal(t, 4, gapped.Total, "the coverage finding is on the image, not a package, so it is not counted")
	clock = now.Add(2 * time.Second)
	cov.ResolvedAt = clock
	require.NoError(t, repo.Upsert(ctx, []finding.Finding{cov}))
	healed, err := svc.OnPackagesOf(ctx, image, nil, 5)
	require.NoError(t, err)
	require.Empty(t, healed.CoverageGaps)
	require.False(t, healed.AtLeast())

	empty, err := svc.OnPackagesOf(ctx, otherImage, nil, 5)
	require.NoError(t, err)
	require.Zero(t, empty.Total)
	require.False(t, empty.InventoryKnown, "an image with no recorded packages is not a measured zero")

	// Ids past one batch are summed: p2 opens the list, p1 closes it, and 1098
	// packages with no findings sit between them in other batches.
	ids := []string{p2}
	for i := range 1098 {
		ids = append(ids, fmt.Sprintf("pkg:deb/%s/filler%d@1.0", p, i))
	}
	ids = append(ids, p1)
	counts, err := repo.RollupOpenOnPackages(ctx, ids, 5)
	require.NoError(t, err)
	require.Equal(t, 4, counts.Total, "f3 and f6 on the first package, f1 and f2 on the last")
	require.Equal(t, 1, counts.KEV)

	// A failed query is an error, not an empty rollup.
	cancelled, stop := context.WithCancel(ctx)
	stop()
	failed, err := repo.RollupOpenOnPackages(cancelled, ids, 5)
	require.Error(t, err)
	require.Zero(t, failed.Total)
}
