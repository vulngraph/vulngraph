//go:build integration

package asset

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// A sync batch stamps many assets with one last_seen. The cursor walk must
// return each of them exactly once: binding the cursor as a time.Time truncated
// last_seen (DateTime64(9)) to the second and skipped every row left in it.
func TestCHRepo_CursorWalkSharedLastSeen(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	svc := NewService(NewCHRepo(ch))

	p := "it-" + time.Now().Format("150405.000000") + "-"
	typ := "it_cursor_walk_" + strconv.FormatInt(time.Now().UnixNano(), 10)
	// Sub-second last_seen, shared by every row.
	seen := time.Now().UTC().Truncate(time.Second).Add(123456789 * time.Nanosecond)

	const total, pageSize = 25, 10
	want := make([]string, 0, total)
	assets := make([]Asset, 0, total)
	for i := 0; i < total; i++ {
		id := p + strconv.Itoa(1000+i)
		want = append(want, id)
		assets = append(assets, Asset{ID: id, Name: id, Type: typ, Provider: ProviderAWS, DiscoveredAt: seen, LastSeen: seen})
	}
	require.NoError(t, svc.Ingest(ctx, assets, nil))
	t.Cleanup(func() { _ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE id LIKE ?", p+"%") })

	var got []string
	cursor, pages := "", 0
	for {
		page, err := svc.List(ctx, Filter{Type: typ, Limit: pageSize, Cursor: cursor})
		require.NoError(t, err)
		for _, a := range page {
			got = append(got, a.ID)
		}
		pages++
		require.Less(t, pages, 20, "cursor walk did not terminate")
		if len(page) < pageSize {
			break
		}
		cursor = EncodeCursor(page[len(page)-1])
	}

	require.Equal(t, 3, pages, "25 rows at 10 per page")
	require.ElementsMatch(t, want, got, "every asset exactly once")
}
