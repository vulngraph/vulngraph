//go:build integration

package finding

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
)

func TestEnrichmentCheckPageBoundsAndRawProgress(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires migrated ClickHouse")
	}
	ctx := t.Context()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	source := "check-page-" + uuid.NewString()
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		require.NoError(t, ch.Exec(cleanup, "DELETE FROM findings WHERE source=? SETTINGS mutations_sync=1", source))
		require.NoError(t, ch.Exec(cleanup, "DELETE FROM finding_enrichment WHERE startsWith(id,?) SETTINGS mutations_sync=1", source))
	})
	repo := NewCHRepo(ch)
	now := time.Now().UTC().Truncate(time.Millisecond)
	var rows []Finding
	var enrichments []Enrichment
	for i := range 3 {
		id := fmt.Sprintf("%s-%d", source, i)
		row := Finding{ID: id, Source: source, Severity: SeverityHigh, Metadata: map[string]string{SecretValidityKey: strings.Repeat("x", 2<<20)}}
		if i == 0 {
			row.ResolvedAt = now
		}
		rows = append(rows, row)
		enrichments = append(enrichments, Enrichment{ID: id, Score: 30, EnrichedAt: now})
	}
	require.NoError(t, repo.Upsert(ctx, rows))
	require.NoError(t, repo.UpsertEnrichment(ctx, enrichments))
	scope := SweepRange{Source: source, ThroughID: source + "-z"}
	after := ""
	for i := range 3 {
		page, checks, err := repo.EnrichmentCheckPage(ctx, scope, after, 8192, now, []string{SecretValidityKey}, nil)
		require.NoError(t, err)
		require.Equal(t, []string{rows[i].ID}, page.IDs, "two2MiB values plus their fields cannot fit a4MiB retained page")
		require.Equal(t, i == 2, page.Done, "clipping is not EOF, even with fewer than8192 query rows")
		require.Equal(t, rows[i].ID, page.AfterID)
		if i == 0 {
			require.Empty(t, checks, "resolved keys still advance")
		} else {
			require.Len(t, checks, 1)
			require.Len(t, checks[0].Metadata[SecretValidityKey], 2<<20)
		}
		after = page.AfterID
	}
	// Row count and result eligibility are separate. A full final raw page
	// needs an empty next query; deleting its seek row cannot change that rule.
	last, checks, err := repo.EnrichmentCheckPage(ctx, scope, rows[1].ID, 1, now, []string{SecretValidityKey}, nil)
	require.NoError(t, err)
	require.Len(t, checks, 1)
	require.False(t, last.Done)
	require.NoError(t, ch.Exec(ctx, "DELETE FROM findings WHERE source=? AND id=? SETTINGS mutations_sync=1", source, last.AfterID))
	empty, checks, err := repo.EnrichmentCheckPage(ctx, scope, last.AfterID, 1, now, []string{SecretValidityKey}, nil)
	require.NoError(t, err)
	require.True(t, empty.Done)
	require.Empty(t, empty.IDs)
	require.Empty(t, checks)
	// A row too large to retain fails without returning a checkpoint.
	oversized := Finding{ID: source + "-z", Source: source, Metadata: map[string]string{SecretValidityKey: strings.Repeat("z", 4<<20)}}
	require.NoError(t, repo.Upsert(ctx, []Finding{oversized}))
	bad, _, err := repo.EnrichmentCheckPage(ctx, scope, last.AfterID, 8192, now, []string{SecretValidityKey}, nil)
	require.ErrorContains(t, err, "single projected row exceeds logical byte bound")
	require.Empty(t, bad.IDs)
	require.False(t, bad.Done)
	// Fields outside the fingerprint projection do not consume its byte cap.
	projected, checks, err := repo.EnrichmentCheckPage(ctx, scope, last.AfterID, 8192, now, nil, nil)
	require.NoError(t, err)
	require.Equal(t, []string{oversized.ID}, projected.IDs)
	require.True(t, projected.Done)
	require.Empty(t, checks, "unmeasured remains for cold backfill")
}
