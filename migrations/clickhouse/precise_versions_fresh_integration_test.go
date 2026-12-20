//go:build integration

package clickhouse

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// These tests call the fresh-install functions directly on the Atomic test
// database, bypassing the Shared-only engine dispatch: DROP and CREATE behave
// the same there, and no Shared database is available to the suite.

func tableUUIDs(t *testing.T, ctx context.Context, db *sql.DB) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, c := range versionColumns {
		var id string
		require.NoError(t, db.QueryRowContext(ctx, `SELECT toString(uuid) FROM system.tables WHERE database=currentDatabase() AND name=?`, c.table).Scan(&id), c.table)
		out[c.table] = id
	}
	return out
}

func rowCount(t *testing.T, ctx context.Context, db *sql.DB, name string) uint64 {
	t.Helper()
	var n uint64
	require.NoError(t, db.QueryRowContext(ctx, "SELECT count() FROM "+ident(name)).Scan(&n), name)
	return n
}

func versionType(t *testing.T, ctx context.Context, db *sql.DB, name, column string) string {
	t.Helper()
	var typ string
	require.NoError(t, db.QueryRowContext(ctx, `SELECT type FROM system.columns WHERE database=currentDatabase() AND table=? AND name=?`, name, column).Scan(&typ))
	return typ
}

func TestFreshInstallEmptyTablesBothDirections(t *testing.T) {
	ctx, db, _ := versionTestDB(t)
	store := sqlFreshStore{db}
	before := tableUUIDs(t, ctx, db)

	require.NoError(t, freshInstall(ctx, store, "Atomic", "DateTime64(9)"))
	assertVersions(t, ctx, db, "DateTime64(9)")
	after := tableUUIDs(t, ctx, db)
	for _, c := range versionColumns {
		require.NotEqual(t, before[c.table], after[c.table], c.table+" must have been recreated")
		if c.table != "sync_state" {
			require.Zero(t, rowCount(t, ctx, db, c.table), c.table)
		}
	}
	require.EqualValues(t, 1, rowCount(t, ctx, db, "sync_state"))
	var version uint64
	require.NoError(t, db.QueryRowContext(ctx, `SELECT version FROM sync_state WHERE key='topology_version'`).Scan(&version))
	require.EqualValues(t, 1, version)

	require.NoError(t, freshInstall(ctx, store, "Atomic", "DateTime64(9)"), "a rerun is a no-op")
	require.Equal(t, after, tableUUIDs(t, ctx, db))

	require.NoError(t, freshInstall(ctx, store, "Atomic", "DateTime"))
	assertVersions(t, ctx, db, "DateTime")
	require.EqualValues(t, 1, rowCount(t, ctx, db, "sync_state"))
}

func TestFreshInstallRefusesPopulatedLateTableWithoutDropping(t *testing.T) {
	ctx, db, _ := versionTestDB(t)
	require.NoError(t, exec(ctx, db, `INSERT INTO phishing_candidates(id,domain,detected_at) VALUES('candidate','example.invalid',now())`))
	before := tableUUIDs(t, ctx, db)

	err := freshInstall(ctx, sqlFreshStore{db}, "Atomic", "DateTime64(9)")

	require.ErrorContains(t, err, "phishing_candidates")
	require.ErrorContains(t, err, "do not drop them blindly")
	require.Equal(t, before, tableUUIDs(t, ctx, db), "no table may have been dropped")
	assertVersions(t, ctx, db, "DateTime")
	require.EqualValues(t, 1, rowCount(t, ctx, db, "phishing_candidates"))
}

// insertingStore writes a row into a table on its n-th inspection, which is
// the recheck immediately before that table's DROP (the first is the preflight).
type insertingStore struct {
	freshStore
	t      *testing.T
	ctx    context.Context
	db     *sql.DB
	table  string
	insert string
	n      int
	seen   int
}

func (s *insertingStore) tableState(ctx context.Context, c canonicalTable) (tableState, error) {
	if c.name == s.table {
		s.seen++
		if s.seen == s.n {
			require.NoError(s.t, exec(s.ctx, s.db, s.insert))
		}
	}
	return s.freshStore.tableState(ctx, c)
}

func TestFreshInstallRechecksEachTableBeforeItsDrop(t *testing.T) {
	ctx, db, _ := versionTestDB(t)
	store := &insertingStore{
		freshStore: sqlFreshStore{db}, t: t, ctx: ctx, db: db, table: "signals", n: 2,
		insert: `INSERT INTO signals(id,factors,created_at,synced_at) VALUES('late','[]',now(),now())`,
	}
	before := tableUUIDs(t, ctx, db)

	err := freshInstall(ctx, store, "Atomic", "DateTime64(9)")

	require.ErrorContains(t, err, "signals")
	after := tableUUIDs(t, ctx, db)
	require.Equal(t, before["signals"], after["signals"], "signals holds a row and must not be dropped")
	require.Equal(t, before["beliefs"], after["beliefs"], "tables after the failure are untouched")
	require.Equal(t, before["phishing_candidates"], after["phishing_candidates"])
	require.EqualValues(t, 1, rowCount(t, ctx, db, "signals"))
	require.Equal(t, "DateTime", versionType(t, ctx, db, "signals", "synced_at"))
	// Tables recreated before the failure were proven empty, so nothing was lost.
	require.Equal(t, "DateTime64(9)", versionType(t, ctx, db, "assets", "synced_at"))
	require.EqualValues(t, 1, rowCount(t, ctx, db, "sync_state"))
}

func TestFreshInstallResumesAfterDrop(t *testing.T) {
	ctx, db, _ := versionTestDB(t)
	require.NoError(t, exec(ctx, db, "DROP TABLE findings SYNC"))

	require.NoError(t, freshInstall(ctx, sqlFreshStore{db}, "Atomic", "DateTime64(9)"))

	assertVersions(t, ctx, db, "DateTime64(9)")
	require.Zero(t, rowCount(t, ctx, db, "findings"))
}

func TestFreshInstallResumesAfterCreateWithoutSeed(t *testing.T) {
	ctx, db, _ := versionTestDB(t)
	require.NoError(t, freshInstall(ctx, sqlFreshStore{db}, "Atomic", "DateTime64(9)"))
	require.NoError(t, exec(ctx, db, "TRUNCATE TABLE sync_state"))
	uuids := tableUUIDs(t, ctx, db)

	require.NoError(t, freshInstall(ctx, sqlFreshStore{db}, "Atomic", "DateTime64(9)"))

	require.EqualValues(t, 1, rowCount(t, ctx, db, "sync_state"))
	require.Equal(t, uuids, tableUUIDs(t, ctx, db), "no table is recreated on resume")
}

func TestFreshInstallRefusesDetachedTable(t *testing.T) {
	ctx, db, _ := versionTestDB(t)
	require.NoError(t, exec(ctx, db, "DETACH TABLE signals PERMANENTLY SYNC"))
	t.Cleanup(func() { _ = exec(context.Background(), db, "ATTACH TABLE signals") })

	err := freshInstall(ctx, sqlFreshStore{db}, "Atomic", "DateTime64(9)")

	require.ErrorContains(t, err, "detached")
	require.NoError(t, exec(ctx, db, "ATTACH TABLE signals"))
	assertVersions(t, ctx, db, "DateTime")
}

func TestFreshInstallRefusesWrongColumnSet(t *testing.T) {
	ctx, db, _ := versionTestDB(t)
	require.NoError(t, exec(ctx, db, "ALTER TABLE beliefs ADD COLUMN extra String"))
	before := tableUUIDs(t, ctx, db)

	err := freshInstall(ctx, sqlFreshStore{db}, "Atomic", "DateTime64(9)")

	require.ErrorContains(t, err, "differ")
	require.Equal(t, before, tableUUIDs(t, ctx, db))
}

func TestFreshInstallRefusesPendingMutation(t *testing.T) {
	ctx, db, _ := versionTestDB(t)
	require.NoError(t, exec(ctx, db, `INSERT INTO assets(id,type,name,last_seen,synced_at) VALUES('pending','ec2_instance','old',now(),now())`))
	require.NoError(t, exec(ctx, db, "SYSTEM STOP MERGES assets"))
	require.NoError(t, exec(ctx, db, `ALTER TABLE assets UPDATE name='new' WHERE id='pending' SETTINGS mutations_sync=0`))
	before := tableUUIDs(t, ctx, db)

	err := freshInstall(ctx, sqlFreshStore{db}, "Atomic", "DateTime64(9)")

	require.ErrorContains(t, err, "pending mutation")
	require.Equal(t, before, tableUUIDs(t, ctx, db))
	require.NoError(t, exec(ctx, db, "SYSTEM START MERGES assets"))
}

// tableSchemas lists, per version table, everything a reader can see of its
// definition: columns with types and defaults, engine (with any Shared prefix
// removed), sorting key, TTL (part of engine_full) and skip indexes. With
// identityTTL, a toDateTime() wrapper around the version column in the TTL is
// dropped; see TestFreshInstallAndCopyPathLeaveTheSameSchema.
func tableSchemas(t *testing.T, ctx context.Context, db *sql.DB, identityTTL bool) []string {
	t.Helper()
	var out []string
	for _, c := range versionColumns {
		rows, err := db.QueryContext(ctx, `SELECT name, type, default_kind, default_expression FROM system.columns WHERE database=currentDatabase() AND table=? ORDER BY position`, c.table)
		require.NoError(t, err)
		for rows.Next() {
			var name, typ, kind, expr string
			require.NoError(t, rows.Scan(&name, &typ, &kind, &expr))
			out = append(out, fmt.Sprintf("%s column %s %s %s %s", c.table, name, typ, kind, expr))
		}
		require.NoError(t, rows.Err())
		require.NoError(t, rows.Close())

		var engineFull, sortingKey string
		require.NoError(t, db.QueryRowContext(ctx, `SELECT engine_full, sorting_key FROM system.tables WHERE database=currentDatabase() AND name=?`, c.table).Scan(&engineFull, &sortingKey))
		engineFull = strings.Replace(engineFull, "SharedReplacing", "Replacing", 1)
		if identityTTL {
			engineFull = strings.Replace(engineFull, "toDateTime("+c.column+") +", c.column+" +", 1)
		}
		out = append(out, fmt.Sprintf("%s engine %s key %s", c.table, engineFull, sortingKey))

		idx, err := db.QueryContext(ctx, `SELECT name, type_full, expr, granularity FROM system.data_skipping_indices WHERE database=currentDatabase() AND table=? ORDER BY name`, c.table)
		require.NoError(t, err)
		for idx.Next() {
			var name, typ, expr string
			var granularity uint64
			require.NoError(t, idx.Scan(&name, &typ, &expr, &granularity))
			out = append(out, fmt.Sprintf("%s index %s %s %s %d", c.table, name, typ, expr, granularity))
		}
		require.NoError(t, idx.Err())
		require.NoError(t, idx.Close())
	}
	return out
}

// Both paths must leave an equivalent schema, in both directions. Up, the
// schemas are byte-equal. Down, the copy path leaves the toDateTime(col) TTL
// wrapper that the up migration added (copyDDL only rewrites a TTL that starts
// with the bare column), while the fresh path recreates migration 1's
// definition. toDateTime of a DateTime column is the identity, so the down
// comparison ignores that one wrapper and nothing else.
func TestFreshInstallAndCopyPathLeaveTheSameSchema(t *testing.T) {
	ctxCopy, copied, p := versionTestDB(t)
	seedVersions(t, ctxCopy, copied)
	_, err := p.UpTo(ctxCopy, 3)
	require.NoError(t, err)
	ctxFresh, fresh, _ := versionTestDB(t)
	require.NoError(t, freshInstall(ctxFresh, sqlFreshStore{fresh}, "Atomic", "DateTime64(9)"))

	require.Equal(t, tableSchemas(t, ctxCopy, copied, false), tableSchemas(t, ctxFresh, fresh, false))

	_, err = p.DownTo(ctxCopy, 2)
	require.NoError(t, err)
	require.NoError(t, freshInstall(ctxFresh, sqlFreshStore{fresh}, "Atomic", "DateTime"))
	require.Equal(t, tableSchemas(t, ctxCopy, copied, true), tableSchemas(t, ctxFresh, fresh, true))
}
