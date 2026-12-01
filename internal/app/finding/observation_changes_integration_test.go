//go:build integration

package finding

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// A re-observation is compared with the stored latest version, and a changed
// batch is paged back by key — through the real tables, both id transports and
// a second write of the same batch.
func TestFindingObservationChangesAgainstClickHouse(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" || os.Getenv("TEST_CLICKHOUSE_ADMIN_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx := t.Context()
	ch, err := db.NewCH(ctx, dsn, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	// The application user cannot delete; cleanup runs as the fixture admin.
	admin, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_ADMIN_URL"), 1)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close() })
	prefix := "finding-changes-" + uuid.NewString() + "-"
	batch := prefix + "batch"
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		require.NoError(t, admin.Exec(cleanup, "DELETE FROM findings WHERE startsWith(id,?) SETTINGS mutations_sync=1", prefix))
		require.NoError(t, admin.Exec(cleanup, "DELETE FROM finding_changes WHERE startsWith(batch,?) SETTINGS mutations_sync=1", prefix))
	})
	clock := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	repo := NewCHRepo(ch, WithClock(func() time.Time { clock = clock.Add(time.Second); return clock }))
	svc := NewService(repo)
	diff := ObservationDiff{MetadataKeys: []string{SecretValidityKey}, Unchanged: func(stored, observed Finding) bool {
		return stored.Severity == observed.Severity && stored.Type == observed.Type && stored.ResourceID == observed.ResourceID &&
			stored.CheckID == observed.CheckID && stored.Metadata[SecretValidityKey] == observed.Metadata[SecretValidityKey]
	}}
	const total = 1201 // above the literal-IN transport's 500 ids
	observe := func(revision int) []Finding {
		found := make([]Finding, total)
		for i := range found {
			severity := SeverityHigh
			if revision > 0 && i%100 == 1 {
				severity = SeverityCritical
			}
			found[i] = Finding{ID: fmt.Sprintf("%s%05d", prefix, i), Source: "changes", Type: "secret", Severity: severity,
				ResourceID: fmt.Sprintf("resource-%d", i), CheckID: "check", DetectedAt: clock,
				Metadata: map[string]string{SecretValidityKey: SecretValidityActive, "unrelated": fmt.Sprint(revision)}}
		}
		return found
	}

	first, err := svc.RecordObservedChanges(ctx, observe(0), diff)
	require.NoError(t, err)
	require.Len(t, first.New, total)
	require.Empty(t, first.Changed)

	same, err := svc.RecordObservedChanges(ctx, observe(0), diff)
	require.NoError(t, err)
	require.Empty(t, same.New, "an identical re-observation creates nothing")
	require.Empty(t, same.Changed, "an identical re-observation changes nothing")

	changed, err := svc.RecordObservedChanges(ctx, observe(1), diff)
	require.NoError(t, err)
	require.Empty(t, changed.New)
	require.Len(t, changed.Changed, 12, "only the findings whose severity moved; unrelated metadata is not read")

	stored, err := repo.StoredObservationsByIDs(ctx, []string{changed.Changed[0].ID, prefix + "missing"}, diff.MetadataKeys)
	require.NoError(t, err)
	require.Len(t, stored, 1)
	row := stored[changed.Changed[0].ID]
	require.Equal(t, StoredObservation{Source: "changes", Type: "secret", ResourceID: "resource-1", CheckID: "check",
		Severity: SeverityCritical, FirstSeen: row.FirstSeen, Metadata: map[string]string{SecretValidityKey: SecretValidityActive},
		LastObserved: row.LastObserved, Region: row.Region, ResourceType: row.ResourceType}, row)
	require.False(t, row.FirstSeen.IsZero())
	require.WithinDuration(t, time.Now(), row.LastObserved, time.Minute, "the stamp of the write that changed it")

	require.NoError(t, svc.Resolve(ctx, []Finding{{ID: changed.Changed[0].ID}}, ReasonFixed))
	reopened, err := svc.RecordObservedChanges(ctx, observe(1), diff)
	require.NoError(t, err)
	require.Equal(t, []ObservedRef{changed.Changed[0]}, reopened.Changed, "a resolved finding seen again is a change")

	// The batch pages in key order, twice-written rows appear once, and another
	// batch's rows are never returned.
	require.NoError(t, svc.RecordFindingChanges(ctx, batch, first.New))
	require.NoError(t, svc.RecordFindingChanges(ctx, batch, first.New[:700]))
	require.NoError(t, svc.RecordFindingChanges(ctx, batch+"-other", []ObservedRef{{ID: prefix + "zzzzz", Source: "changes"}}))
	var got []ObservedRef
	after := ""
	for {
		page, err := svc.ChangedFindingsPage(ctx, batch, after, 500)
		require.NoError(t, err)
		got = append(got, page...)
		if len(page) < 500 {
			break
		}
		after = page[len(page)-1].ID
	}
	require.Equal(t, first.New, got)
	_, err = repo.StoredObservationsByIDs(ctx, []string{changed.Changed[0].ID}, nil)
	require.Error(t, err)
	_, err = svc.ChangedFindingsPage(ctx, "", "", 10)
	require.Error(t, err)
	_, err = svc.ChangedFindingsPage(ctx, batch, "", 1025)
	require.Error(t, err)
}
