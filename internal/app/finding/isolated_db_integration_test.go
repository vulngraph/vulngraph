//go:build integration

package finding

import (
	"context"
	"database/sql"
	"io/fs"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/migrations"
)

// isolatedFindingDB gives a test that reads whole tables (an unfiltered
// Summary, a raw scan, stopped merges) a freshly migrated ClickHouse database
// of its own, dropped afterwards, so no other test's rows reach it and its
// SYSTEM STOP MERGES touches only its own tables. ch connects as the
// application user and admin as TEST_CLICKHOUSE_ADMIN_URL's user, both on the
// new database. CI sets both URLs; a CI run without the admin URL fails
// instead of skipping, so these tests cannot silently stop running.
func isolatedFindingDB(t *testing.T) (ch, admin *db.CH) {
	t.Helper()
	dsn, adminDSN := os.Getenv("TEST_CLICKHOUSE_URL"), os.Getenv("TEST_CLICKHOUSE_ADMIN_URL")
	if dsn == "" || adminDSN == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CI must set TEST_CLICKHOUSE_URL and TEST_CLICKHOUSE_ADMIN_URL for the isolated finding tests")
		}
		t.Skip("requires migrated ClickHouse and an admin that can create databases")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	name := "test_finding_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	root, err := db.NewCH(ctx, adminDSN, 1)
	require.NoError(t, err)
	if err := root.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		_ = root.Close()
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		drop, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		require.NoError(t, root.Exec(drop, "DROP DATABASE IF EXISTS "+name+" SYNC"))
		_ = root.Close()
	})
	migrateClickHouse(ctx, t, withDatabase(t, adminDSN, name))
	ch, err = db.NewCH(ctx, withDatabase(t, dsn, name), 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	admin, err = db.NewCH(ctx, withDatabase(t, adminDSN, name), 1)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close() })
	return ch, admin
}

func withDatabase(t *testing.T, dsn, database string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	require.NoError(t, err)
	u.Path = "/" + database
	return u.String()
}

func migrateClickHouse(ctx context.Context, t *testing.T, dsn string) {
	t.Helper()
	conn, err := sql.Open("clickhouse", dsn)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	files, err := fs.Sub(migrations.FS, "clickhouse")
	require.NoError(t, err)
	provider, err := goose.NewProvider(goose.DialectClickHouse, conn, files, migrations.ProviderOptions(goose.DialectClickHouse))
	require.NoError(t, err)
	_, err = provider.Up(ctx)
	require.NoError(t, err)
}
