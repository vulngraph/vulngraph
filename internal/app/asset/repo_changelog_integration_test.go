//go:build integration

package asset

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// LastLoggedValues returns the newest non-empty value per asset and field
// through the real query: an "→ ∅" row an earlier version wrote for an unread
// sync is skipped, and fields not asked for are not returned.
func TestLastLoggedValues_AgainstClickHouse(t *testing.T) {
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	defer ch.Close()
	id := "lastread-" + uuid.NewString()
	t.Cleanup(func() {
		_ = ch.Exec(context.Background(), "DELETE FROM asset_change_log WHERE asset_id = ? SETTINGS mutations_sync=1", id)
	})
	repo := NewCHRepo(ch)
	// changed_at is the insert second, so each write is a second apart.
	for _, c := range []FieldChange{
		{AssetID: id, Field: "meta:dependabot_alerts", NewValue: "enabled"},
		{AssetID: id, Field: "meta:dependabot_alerts", OldValue: "enabled", NewValue: ""},
		{AssetID: id, Field: "meta:default_branch", NewValue: "main"},
	} {
		require.NoError(t, repo.WriteChangeLog(ctx, "gh", []FieldChange{c}))
		time.Sleep(1100 * time.Millisecond)
	}
	got, err := repo.LastLoggedValues(ctx, []string{id}, []string{"meta:dependabot_alerts"})
	require.NoError(t, err)
	require.Equal(t, map[string]map[string]string{id: {"meta:dependabot_alerts": "enabled"}}, got)
}
