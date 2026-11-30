//go:build integration

package finding

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
)

func TestSweepCandidatesSkipOnlyAbsentPhysicalSeverity(t *testing.T) {
	dsn, adminDSN := os.Getenv("TEST_CLICKHOUSE_URL"), os.Getenv("TEST_CLICKHOUSE_ADMIN_URL")
	if dsn == "" || adminDSN == "" {
		t.Skip("requires isolated migrated ClickHouse and merge-test admin")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, dsn, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	admin, err := db.NewCH(ctx, adminDSN, 1)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close() })
	for _, table := range []string{"findings", "finding_enrichment"} {
		require.NoError(t, admin.Exec(ctx, "SELECT throwIf(count() != 0, 'isolated table must be empty') FROM "+table))
		require.NoError(t, admin.Exec(ctx, "SYSTEM STOP MERGES "+table))
	}
	prefix := "empty-severity-" + uuid.NewString() + "-"
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		for _, table := range []string{"findings", "finding_enrichment"} {
			require.NoError(t, admin.Exec(cleanup, "SYSTEM START MERGES "+table))
			require.NoError(t, admin.Exec(cleanup, "DELETE FROM "+table+" WHERE startsWith(id,?) SETTINGS mutations_sync=1", prefix))
		}
	})
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	version := base
	repo := NewCHRepo(ch, WithClock(func() time.Time { return version }))
	write := func(key, source string, severity Severity, offset int, resolved bool) {
		t.Helper()
		version = base.Add(time.Duration(offset) * time.Second)
		f := Finding{ID: prefix + key, Source: source, Severity: severity, DetectedAt: base}
		if resolved {
			f.ResolvedAt = version
		}
		require.NoError(t, repo.Upsert(ctx, []Finding{f}))
	}
	scope := SweepRange{Source: prefix, ThroughID: prefix + "b"}
	write("a", prefix, SeverityHigh, 0, false)
	write("b", prefix, SeverityHigh, 0, false)
	write("c", prefix, SeverityCritical, 0, false)         // Outside the captured range.
	write("a", prefix+"other", SeverityCritical, 0, false) // Different source.
	page, eligible, err := repo.SweepCandidates(ctx, scope, "", 1, Filter{Unenriched: true, Severity: SeverityCritical})
	require.NoError(t, err)
	require.True(t, page.Done)
	require.Empty(t, page.IDs)
	require.Empty(t, eligible)
	page, eligible, err = repo.SweepCandidates(ctx, scope, "", 1, Filter{Unenriched: true, Severity: SeverityHigh})
	require.NoError(t, err)
	require.False(t, page.Done)
	require.Equal(t, []string{prefix + "a"}, page.IDs)
	require.Equal(t, page.IDs, eligible)

	// A negative observation is not cached across passes. A later severity
	// change in the same captured ID range is visible to the next pass.
	write("a", prefix, SeverityCritical, 2, false)
	page, eligible, err = repo.SweepCandidates(ctx, scope, "", 1, Filter{Unenriched: true, Severity: SeverityCritical})
	require.NoError(t, err)
	require.Equal(t, []string{prefix + "a"}, eligible)
	require.False(t, page.Done)

	// Retained stale and resolved matches may cause extra enumeration. They
	// must never establish eligibility or suppress a newer matching observation.
	write("b", prefix, SeverityMedium, 1, false)
	write("b", prefix, SeverityHigh, 3, false)
	write("a", prefix, SeverityCritical, 3, true)
	page, eligible, err = repo.SweepCandidates(ctx, scope, "", 2, Filter{Unenriched: true, Severity: SeverityMedium})
	require.NoError(t, err)
	require.Equal(t, []string{prefix + "b"}, page.IDs)
	require.True(t, page.Done)
	require.Empty(t, eligible)
	_, eligible, err = repo.SweepCandidates(ctx, scope, "", 2, Filter{Unenriched: true, Severity: SeverityCritical})
	require.NoError(t, err)
	require.Empty(t, eligible)
	write("a", prefix, SeverityCritical, 4, false)
	_, eligible, err = repo.SweepCandidates(ctx, scope, "", 2, Filter{Unenriched: true, Severity: SeverityCritical})
	require.NoError(t, err)
	require.Equal(t, []string{prefix + "a"}, eligible)

	require.NoError(t, admin.Exec(ctx, "SYSTEM START MERGES findings"))
	require.NoError(t, admin.Exec(ctx, "OPTIMIZE TABLE findings FINAL"))
	page, eligible, err = repo.SweepCandidates(ctx, scope, "", 2, Filter{Unenriched: true, Severity: SeverityMedium})
	require.NoError(t, err)
	require.True(t, page.Done)
	require.Empty(t, page.IDs)
	require.Empty(t, eligible)
	_, eligible, err = repo.SweepCandidates(ctx, scope, "", 2, Filter{Unenriched: true, Severity: SeverityCritical})
	require.NoError(t, err)
	require.Equal(t, []string{prefix + "a"}, eligible)

	stopped, stop := context.WithCancel(ctx)
	stop()
	page, _, err = repo.SweepCandidates(stopped, scope, "", 2, Filter{Unenriched: true, Severity: SeverityLow})
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, page.Done, "cancellation is not successful absence")
	require.NoError(t, ch.Close())
	page, _, err = repo.SweepCandidates(ctx, scope, "", 2, Filter{Unenriched: true, Severity: SeverityLow})
	require.Error(t, err)
	require.False(t, page.Done, "a database error must not skip the pass")
}
