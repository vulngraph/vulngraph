//go:build integration

package finding

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Two rows for one finding that fall in different write chunks used to be
// stored as two versions with one timestamp, which readers resolved differently.
func TestUpsertStoresOneVersionForARepeatedFindingAcrossChunks(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx := t.Context()
	ch, err := db.NewCH(ctx, dsn, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)
	source := fmt.Sprintf("repeat-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_ = ch.Exec(context.Background(), "ALTER TABLE findings DELETE WHERE source=? SETTINGS mutations_sync=1", source)
	})
	row := func(id, resource string) Finding {
		return Finding{ID: id, Source: source, Severity: SeverityHigh, Title: "t", CheckID: "check-" + resource, ResourceID: resource, DetectedAt: time.Now()}
	}
	// More rows than one chunk holds, with the repeat at both ends.
	rows := []Finding{row("repeated", "first")}
	for i := range 2500 {
		rows = append(rows, row(fmt.Sprintf("filler-%d", i), "filler"))
	}
	rows = append(rows, row("repeated", "last"))
	require.NoError(t, repo.Upsert(ctx, rows))

	var versions uint64
	require.NoError(t, ch.Select(ctx, func(r driver.Rows) error {
		r.Next()
		return r.Scan(&versions)
	}, "SELECT count() FROM findings WHERE source=? AND id='repeated'", source))
	require.EqualValues(t, 1, versions)
	got, err := repo.ByIDs(ctx, []string{"repeated"})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "last", got[0].ResourceID)
	first, err := repo.CountByCheckID(ctx, source, "check-first")
	require.NoError(t, err)
	last, err := repo.CountByCheckID(ctx, source, "check-last")
	require.NoError(t, err)
	require.Equal(t, []int{0, 1}, []int{first, last})
}
