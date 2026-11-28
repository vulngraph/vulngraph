//go:build integration

package asset

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/db"
)

func TestObservationTransportPreservesLongIDsAndHistory(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx := t.Context()
	ch, err := db.NewCH(ctx, dsn, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	prefix := "history-transport-" + uuid.NewString() + "-"
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		require.NoError(t, ch.Exec(cleanup, "DELETE FROM assets WHERE startsWith(id,?) SETTINGS mutations_sync=1", prefix))
	})
	old := time.Now().UTC().Truncate(time.Second).Add(-30 * 24 * time.Hour)
	rows := make([]Asset, 601)
	ids := make([]string, len(rows))
	for i := range rows {
		// Native transport must handle encoded text literally and split on
		// bytes even when each resulting batch contains fewer than 500 IDs.
		ids[i] = fmt.Sprintf("%s%d-%s", prefix, i, strings.Repeat("é'\\", 512))
		rows[i] = Asset{ID: ids[i], Type: "ec2_instance", Name: "old", Provider: ProviderAWS,
			DiscoveredAt: old, LastSeen: old, Metadata: map[string]string{"version": "old"}}
	}
	repo := NewCHRepo(ch)
	require.NoError(t, repo.UpsertAssets(ctx, rows))
	for i := range rows {
		rows[i].Name, rows[i].DiscoveredAt = "new", old.Add(24*time.Hour)
		rows[i].Metadata = map[string]string{"version": "new"}
	}
	rows[0].Type = "iam_role" // date history is across stored types for the ID
	require.NoError(t, NewService(repo).IngestAssets(ctx, rows))
	ids = append(ids, ids[0], ids[1], prefix+"missing")
	qctx := ch.WithQuerySettings(ctx, map[string]any{"log_comment": prefix, "log_queries": 1, "log_queries_probability": 1})
	got, err := repo.FirstObservationsByIDs(qctx, ids)
	require.NoError(t, err)
	require.Len(t, got, len(rows))
	for _, row := range rows {
		require.True(t, old.Equal(got[row.ID]), "earlier observation must survive re-collection/type change")
	}
	require.NoError(t, ch.Exec(ctx, "SYSTEM FLUSH LOGS"))
	var finished, failed uint64
	require.NoError(t, ch.Select(ctx, func(r driver.Rows) error {
		if !r.Next() {
			return fmt.Errorf("missing terminal history telemetry")
		}
		return r.Scan(&finished, &failed)
	}, `SELECT countIf(type='QueryFinish'),countIf(type!='QueryFinish') FROM system.query_log WHERE log_comment=? AND type!='QueryStart'`, prefix))
	require.EqualValues(t, 2, finished, "1 MiB ID batches must avoid repeated literal lookups")
	require.Zero(t, failed)
	// Check the new physical observation carries the date, rather than an
	// aggregate read being rescued by old versions that may later be merged.
	require.NoError(t, NewService(repo).IngestAssets(ctx, rows))
	count := 0
	require.NoError(t, ch.Select(ctx, func(r driver.Rows) error {
		for r.Next() {
			var id, name, metadata string
			var first time.Time
			if err := r.Scan(&id, &name, &metadata, &first); err != nil {
				return err
			}
			require.Equal(t, "new", name)
			require.Equal(t, map[string]string{"version": "new"}, decodeMap(metadata))
			require.True(t, old.Equal(first))
			count++
		}
		return r.Err()
	}, `SELECT id,argMax(name,synced_at),argMax(metadata,synced_at),argMax(first_discovered_at,synced_at) FROM assets WHERE startsWith(id,?) GROUP BY id`, prefix))
	require.Equal(t, len(rows), count)
}

func TestObservationTransportLeastPrivilege(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("requires isolated migrated ClickHouse with test administrator")
	}
	u, err := url.Parse(dsn)
	require.NoError(t, err)
	database := strings.TrimPrefix(u.Path, "/")
	require.Contains(t, []string{"graph", "vg_query_perf"}, database)
	ctx := t.Context()
	admin, err := db.NewCH(ctx, dsn, 1)
	require.NoError(t, err)
	defer admin.Close()
	user := "history_select_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	password := uuid.NewString()
	require.NoError(t, admin.Exec(ctx, "CREATE USER "+user+" IDENTIFIED BY ?", password))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		// Keep cleanup independent of the test context and open its own client.
		ch, err := db.NewCH(cleanup, dsn, 1)
		require.NoError(t, err)
		defer ch.Close()
		require.NoError(t, ch.Exec(cleanup, "DROP USER "+user))
	})
	require.NoError(t, admin.Exec(ctx, "GRANT SELECT ON "+database+".assets TO "+user))
	u.User = url.UserPassword(user, password)
	reader, err := db.NewCH(ctx, u.String(), 1)
	require.NoError(t, err)
	defer reader.Close()
	var grants []string
	require.NoError(t, reader.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var grant string
			if err := rows.Scan(&grant); err != nil {
				return err
			}
			grants = append(grants, grant)
		}
		return rows.Err()
	}, "SHOW GRANTS"))
	require.Len(t, grants, 1)
	require.Contains(t, grants[0], "GRANT SELECT ON "+database+".assets")
	ids := make([]string, 601)
	for i := range ids {
		ids[i] = fmt.Sprintf("%s-%d", user, i)
	}
	got, err := NewCHRepo(reader).FirstObservationsByIDs(ctx, ids)
	require.NoError(t, err, "native input with SELECT must need no SQL CREATE privilege")
	require.Empty(t, got)
	err = reader.Exec(ctx, "CREATE TEMPORARY TABLE forbidden_history_temp (id String)")
	var denied *clickhouse.Exception
	require.ErrorAs(t, err, &denied)
	require.EqualValues(t, 497, denied.Code, "explicit SQL DDL must remain forbidden")
}
