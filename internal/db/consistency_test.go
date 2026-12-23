package db

import (
	"context"
	"errors"
	"testing"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

var errCaptured = errors.New("captured")

// settingsConn records the query settings each statement's context carries.
type settingsConn struct {
	driver.Conn
	seen []map[string]any
}

func (c *settingsConn) record(ctx context.Context) error {
	settings, _ := ctx.Value(querySettingsKey{}).(map[string]any)
	c.seen = append(c.seen, settings)
	return errCaptured
}

func (c *settingsConn) Query(ctx context.Context, _ string, _ ...any) (driver.Rows, error) {
	return nil, c.record(ctx)
}

func (c *settingsConn) Exec(ctx context.Context, _ string, _ ...any) error {
	return c.record(ctx)
}

func TestReadOwnWritesAppliesSequentialConsistency(t *testing.T) {
	conn := &settingsConn{}
	ch := &CH{conn: conn, sem: make(chan struct{}, 1)}
	noop := func(driver.Rows) error { return nil }

	require.ErrorIs(t, ch.Select(context.Background(), noop, "SELECT 1"), errCaptured)
	require.ErrorIs(t, ch.Select(dbutil.ReadOwnWrites(context.Background()), noop, "SELECT 1"), errCaptured)
	require.ErrorIs(t, ch.Exec(context.Background(), "INSERT INTO t SELECT 1"), errCaptured)
	require.ErrorIs(t, ch.Exec(dbutil.ReadOwnWrites(context.Background()), "INSERT INTO t SELECT 1"), errCaptured)

	require.Len(t, conn.seen, 4)
	require.NotContains(t, conn.seen[0], "select_sequential_consistency", "plain Select must not pay a Keeper sync")
	require.Equal(t, 1, conn.seen[1]["select_sequential_consistency"])
	require.NotContains(t, conn.seen[2], "select_sequential_consistency")
	require.Equal(t, 1, conn.seen[3]["select_sequential_consistency"])
}

func TestReadOwnWritesKeepsCallerSettings(t *testing.T) {
	conn := &settingsConn{}
	ch := &CH{conn: conn, sem: make(chan struct{}, 1)}
	ctx := ch.WithQuerySettings(dbutil.ReadOwnWrites(context.Background()), map[string]any{"max_threads": 1})
	require.ErrorIs(t, ch.Select(ctx, func(driver.Rows) error { return nil }, "SELECT 1"), errCaptured)
	require.Equal(t, 1, conn.seen[0]["max_threads"])
	require.Equal(t, 1, conn.seen[0]["select_sequential_consistency"])
}
