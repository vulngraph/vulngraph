//go:build integration

package finding

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
)

func TestResolutionCandidatesLatestLifecycle(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" || os.Getenv("TEST_CLICKHOUSE_ADMIN_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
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
	t.Cleanup(func() {
		cleanup, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		require.NoError(t, admin.Exec(cleanup, "SYSTEM START MERGES findings"))
		require.NoError(t, admin.Exec(cleanup, "DELETE FROM findings WHERE startsWith(id,'resolution-test-') SETTINGS mutations_sync=1"))
	})
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	version := base
	r := NewCHRepo(ch, WithClock(func() time.Time { return version }))
	write := func(id, source, resource string, offset int, resolved time.Time) {
		t.Helper()
		version = base.Add(time.Duration(offset) * time.Second)
		// Each write is stamped at its own offset, as if by another process: one
		// repo never stamps behind its own last write (version).
		at := version
		require.NoError(t, NewCHRepo(ch, WithClock(func() time.Time { return at })).Upsert(ctx, []Finding{{ID: "resolution-test-" + id, Source: source, Type: "type-" + id,
			CheckID: "check-" + id, ResourceID: resource, Severity: SeverityHigh, Title: "preserve title",
			Metadata: map[string]string{"preserve": "metadata"}, ResolvedAt: resolved, DetectedAt: base}}))
	}
	write("open", "cspm", "a", 1, time.Time{})
	write("reopen", "iac_terraform", "a", 1, base)
	write("reopen", "iac_terraform", "a", 3, time.Time{})
	write("reopen", "iac_terraform", "a", 2, base)
	write("resolved", "cspm", "a", 1, time.Time{})
	write("resolved", "cspm", "a", 3, base)
	write("provider", "provider", "a", 1, time.Time{})
	write("moved-away", "cspm", "a", 1, time.Time{})
	write("moved-away", "provider", "a", 3, time.Time{})
	write("moved-here", "provider", "a", 1, base)
	write("moved-here", "cspm", "a", 3, time.Time{})
	write("other-resource", "cspm", "b", 1, time.Time{})
	write("year-2000", "cspm", "a", 1, time.Date(2000, 6, 1, 0, 0, 0, 0, time.UTC))
	rows, err := r.ResolutionCandidatesByResourceIDs(ctx, []string{"a"})
	require.NoError(t, err)
	var ids []string
	for _, row := range rows {
		ids = append(ids, row.ID)
		require.Equal(t, "a", row.ResourceID)
	}
	require.ElementsMatch(t, []string{"resolution-test-open", "resolution-test-reopen", "resolution-test-moved-here", "resolution-test-year-2000"}, ids)
	// Compare every decision field with the existing full reader, including the
	// application-level year-2000 unknown-resolution boundary.
	full, err := r.ByResourceIDs(ctx, []string{"a"})
	require.NoError(t, err)
	var want []ResolutionCandidate
	for _, f := range full {
		if (f.Source == "cspm" || f.Source == "iac_terraform") && !f.Resolved() {
			want = append(want, ResolutionCandidate{ID: f.ID, Source: f.Source, Type: f.Type,
				ResourceID: f.ResourceID, CheckID: f.CheckID, ResolvedAt: f.ResolvedAt})
		}
	}
	require.ElementsMatch(t, want, rows)
	empty, err := r.ResolutionCandidatesByResourceIDs(ctx, []string{"missing"})
	require.NoError(t, err)
	require.Empty(t, empty)
	empty, err = r.ResolutionCandidatesByResourceIDs(ctx, nil)
	require.NoError(t, err)
	require.Empty(t, empty)
	// The caller carries only a candidate; Resolve must preserve fresh payload.
	version = base.Add(5 * time.Second)
	require.NoError(t, NewService(r).Resolve(ctx, []Finding{{ID: "resolution-test-open"}}, ReasonFixed))
	f, err := r.Get(ctx, "resolution-test-open")
	require.NoError(t, err)
	require.True(t, f.Resolved())
	require.Equal(t, "preserve title", f.Title)
	require.Equal(t, "metadata", f.Metadata["preserve"])
	// The row guard must reject overflow in one query and across transport
	// chunks. Neither case may return a truncated successful candidate set.
	large := make([]Finding, byResourceIDsMaxRows+1)
	for i := range large {
		resource := "cap-a"
		if i == byResourceIDsMaxRows {
			resource = "cap-b"
		}
		large[i] = Finding{ID: fmt.Sprintf("resolution-test-cap-%05d", i), Source: "cspm",
			ResourceID: resource, DetectedAt: base}
	}
	require.NoError(t, r.Upsert(ctx, large))
	atLimit, err := r.ResolutionCandidatesByResourceIDs(ctx, []string{"cap-a"})
	require.NoError(t, err)
	require.Len(t, atLimit, byResourceIDsMaxRows)
	_, err = r.ResolutionCandidatesByResourceIDs(ctx, []string{"cap-a", "cap-b"})
	require.ErrorIs(t, err, ErrResultTooLarge)
	resources := []string{"cap-a"}
	for i := range 499 {
		resources = append(resources, fmt.Sprintf("missing-%d", i))
	}
	resources = append(resources, "cap-b")
	_, err = r.ResolutionCandidatesByResourceIDs(ctx, resources)
	require.ErrorIs(t, err, ErrResultTooLarge)
	canceled, stop := context.WithCancel(ctx)
	stop()
	_, err = r.ResolutionCandidatesByResourceIDs(canceled, []string{"a"})
	require.Error(t, err)
}
