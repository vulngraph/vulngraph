//go:build integration

package finding

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
)

func TestEnrichmentCheckPageLatestProjection(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" || os.Getenv("TEST_CLICKHOUSE_ADMIN_URL") == "" {
		t.Skip("requires isolated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	admin, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_ADMIN_URL"), 1)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close() })
	require.NoError(t, admin.Exec(ctx, "SELECT throwIf(count()!=0,'requires empty isolated findings') FROM findings"))
	require.NoError(t, admin.Exec(ctx, "SYSTEM STOP MERGES findings"))
	require.NoError(t, admin.Exec(ctx, "SYSTEM STOP MERGES finding_enrichment"))
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		require.NoError(t, admin.Exec(cleanup, "SYSTEM START MERGES findings"))
		require.NoError(t, admin.Exec(cleanup, "SYSTEM START MERGES finding_enrichment"))
	})
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	version := base
	r := NewCHRepo(ch, WithClock(func() time.Time { return version }))
	keys := []string{SecretValidityKey, "base_layer_kev", "base_layer_cves", "running_images", "exposed_workloads", "affected_instances", "exposed_instances"}
	f := Finding{ID: "check-one", Source: "base_image", Type: "vulnerability", Severity: SeverityHigh,
		CheckID: "old", ResourceID: "old", Title: "must not project", Description: "wide",
		DetectedAt: base, Metadata: map[string]string{"running_images": "3", "other": "discard"}}
	require.NoError(t, r.Upsert(ctx, []Finding{f}))
	f.CheckID, f.ResourceID, f.Type, f.Severity = "new-check", "new-resource", "secret", SeverityCritical
	f.Metadata = map[string]string{SecretValidityKey: "revoked", "running_images": "", "base_layer_cves": "7",
		"exposed_workloads": "2", "affected_instances": "5", "exposed_instances": "1", "base_layer_kev": "0",
		"other": string([]byte{0xff, 0xfe})}
	version = base.Add(3 * time.Second)
	require.NoError(t, r.Upsert(ctx, []Finding{f}))
	older := f
	older.CheckID, older.Severity, older.Metadata = "late-old", SeverityLow, nil
	// A late write of an older version comes from another process, whose
	// repo has its own clock (a repo never stamps behind its own last write).
	late := NewCHRepo(ch, WithClock(func() time.Time { return base.Add(time.Second) }))
	require.NoError(t, late.Upsert(ctx, []Finding{older}))
	require.NoError(t, r.UpsertEnrichment(ctx, []Enrichment{
		{ID: f.ID, Score: 99, KnownExploited: true, EnrichedAt: base},
		{ID: f.ID, Score: 0, KnownExploited: false, EnrichedAt: base.Add(3 * time.Second)},
		{ID: f.ID, Score: 80, KnownExploited: true, EnrichedAt: base.Add(time.Second)},
	}))
	// An ID under another source must not replace this source's latest inputs.
	otherSource := f
	otherSource.Source, otherSource.ResourceID = "other-source", "wrong-resource"
	version = base.Add(5 * time.Second)
	require.NoError(t, r.Upsert(ctx, []Finding{otherSource}))
	for _, id := range []string{"check-resolved", "check-empty", "check-nil", "check-positive", "check-bytes"} {
		row := Finding{ID: id, Source: f.Source, Severity: SeverityHigh, DetectedAt: base}
		if id == "check-resolved" {
			row.ResolvedAt = base
		}
		if id == "check-bytes" {
			row.Metadata = map[string]string{"running_images": string([]byte{0, 0xff, 0xe2}), SecretValidityKey: "✓"}
		}
		if id == "check-empty" {
			row.Metadata = map[string]string{}
		}
		require.NoError(t, r.Upsert(ctx, []Finding{row}))
	}
	require.NoError(t, r.UpsertEnrichment(ctx, []Enrichment{{ID: "check-positive", Score: 70, KnownExploited: true, EnrichedAt: base}}))
	require.NoError(t, admin.Exec(ctx, `INSERT INTO findings (id,source,type,severity,tags,synced_at)
		VALUES ('check-duplicate','base_image','secret','high',
		map('secret_validity','active','secret_validity','revoked','running_images','2','running_images','4'),?)`, version))
	require.NoError(t, r.UpsertEnrichment(ctx, []Enrichment{
		{ID: "check-resolved", Score: 30, EnrichedAt: base}, {ID: "check-empty", Score: 30, EnrichedAt: base},
		{ID: "check-nil", Score: 30, EnrichedAt: base}, {ID: "check-bytes", Score: 30, EnrichedAt: base}, {ID: "check-duplicate", Score: 30, EnrichedAt: base},
	}))
	require.NoError(t, r.Upsert(ctx, []Finding{{ID: "check-unmeasured", Source: f.Source}, {ID: "check-future", Source: f.Source}}))
	require.NoError(t, r.UpsertEnrichment(ctx, []Enrichment{{ID: "check-future", Score: 50, EnrichedAt: base.Add(7 * time.Second)}}))
	ids := []string{f.ID, "check-resolved", "check-empty", "check-nil", "check-positive", "check-bytes", "check-duplicate", "missing"}
	full, err := r.BySourceIDs(ctx, f.Source, ids)
	require.NoError(t, err)
	want := make(map[string]EnrichmentCheck)
	for _, row := range full {
		metadata := map[string]string{}
		for _, key := range keys {
			if value, ok := row.Metadata[key]; ok {
				metadata[key] = value
			}
		}
		want[row.ID] = EnrichmentCheck{ID: row.ID, Source: row.Source, Type: row.Type, Severity: row.Severity,
			ResourceID: row.ResourceID, CheckID: row.CheckID, ResolvedAt: row.ResolvedAt,
			Score: row.Score, KnownExploited: row.KnownExploited, Metadata: metadata}
	}
	scope := SweepRange{Source: f.Source, ThroughID: "zz"}
	before := base.Add(6 * time.Second)
	page, got, err := r.EnrichmentCheckPage(ctx, scope, "", 8192, before, keys, nil)
	require.NoError(t, err)
	require.Len(t, got, 6)
	require.Equal(t, []string{"check-bytes", "check-duplicate", "check-empty", "check-future", "check-nil", "check-one", "check-positive", "check-resolved", "check-unmeasured"}, page.IDs)
	require.True(t, page.Done)
	require.Equal(t, "check-unmeasured", page.AfterID)
	for _, row := range got {
		require.Equal(t, want[row.ID], row)
	}
	require.Equal(t, "new-check", want[f.ID].CheckID)
	require.Equal(t, SeverityCritical, want[f.ID].Severity)
	require.Zero(t, want[f.ID].Score, "latest zero must clear the old positive score")
	require.False(t, want[f.ID].KnownExploited)
	require.Equal(t, "revoked", want["check-duplicate"].Metadata[SecretValidityKey])
	require.Equal(t, "4", want["check-duplicate"].Metadata["running_images"])
	require.Equal(t, uint8(70), want["check-positive"].Score)
	require.True(t, want["check-positive"].KnownExploited)
	require.Equal(t, string([]byte{0, 0xff, 0xe2}), want["check-bytes"].Metadata["running_images"])
	require.Equal(t, base, want["check-resolved"].ResolvedAt)
	// The same finite raw range includes resolved, missing-enrichment and
	// after-cutoff rows; none of those eligibility decisions can truncate it.
	end, none, err := r.EnrichmentCheckPage(ctx, scope, page.AfterID, 8192, before, keys, nil)
	require.NoError(t, err)
	require.True(t, end.Done)
	require.Empty(t, end.IDs)
	require.Empty(t, none)
	for _, limit := range []int{0, 8193} {
		_, _, err = r.EnrichmentCheckPage(ctx, scope, "", limit, before, keys, nil)
		require.Error(t, err)
	}
	_, _, err = r.EnrichmentCheckPage(ctx, SweepRange{}, "", 1, before, keys, nil)
	require.Error(t, err)
	_, _, err = r.EnrichmentCheckPage(ctx, scope, "", 1, time.Time{}, keys, nil)
	require.Error(t, err)
	_, _, err = r.EnrichmentCheckPage(ctx, scope, "", 1, before, make([]string, 17), nil)
	require.Error(t, err)
	ctxCanceled, stop := context.WithCancel(ctx)
	stop()
	cancelled, _, err := r.EnrichmentCheckPage(ctxCanceled, scope, "", 8192, before, keys, nil)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, cancelled.IDs)
	require.False(t, cancelled.Done)
	// A new current lifecycle value is observed in a new read; a past cursor
	// cannot claim to cover a later update behind it.
	version = base.Add(9 * time.Second)
	require.NoError(t, r.Upsert(ctx, []Finding{{ID: "check-resolved", Source: f.Source, Severity: SeverityCritical}}))
	reopened, projected, err := r.EnrichmentCheckPage(ctx, scope, "check-positive", 1, before, keys, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"check-resolved"}, reopened.IDs)
	require.False(t, reopened.Done)
	require.Len(t, projected, 1)
	require.Equal(t, SeverityCritical, projected[0].Severity)
	require.NoError(t, r.UpsertEnrichment(ctx, []Enrichment{{ID: "check-positive", Score: 99, EnrichedAt: base.Add(10 * time.Second)}}))
	_, projected, err = r.EnrichmentCheckPage(ctx, scope, "check-one", 1, before, keys, nil)
	require.NoError(t, err)
	require.Empty(t, projected)
	_, projected, err = r.EnrichmentCheckPage(ctx, scope, "check-one", 1, base.Add(11*time.Second), keys, nil)
	require.NoError(t, err)
	require.Len(t, projected, 1)
	require.Equal(t, uint8(99), projected[0].Score)
}
