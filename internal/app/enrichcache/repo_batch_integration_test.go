//go:build integration

package enrichcache

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/migrations"
)

func batchCacheStore(t *testing.T) (*PGRepo, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires PostgreSQL")
	}
	ctx := t.Context()
	admin, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	schema := "batchcache_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, err = admin.Exec(ctx, "CREATE SCHEMA "+schema)
	require.NoError(t, err)
	config, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	config.MaxConns = 4
	config.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, config)
	require.NoError(t, err)
	t.Cleanup(func() {
		pool.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, e := admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		require.NoError(t, e)
		admin.Close()
	})
	data, err := migrations.FS.ReadFile("postgres/00001_init.sql")
	require.NoError(t, err)
	statement := "CREATE TABLE enrich_cache (" + strings.SplitN(strings.SplitN(string(data), "CREATE TABLE enrich_cache (", 2)[1], ";", 2)[0] + ";"
	_, err = pool.Exec(ctx, statement)
	require.NoError(t, err)
	alertDDL := "CREATE TABLE finding_alert_state (" + strings.SplitN(strings.SplitN(string(data), "CREATE TABLE finding_alert_state (", 2)[1], ";", 2)[0] + ";"
	_, err = pool.Exec(ctx, alertDDL)
	require.NoError(t, err)
	applyLaterAlters(t, ctx, pool, "enrich_cache", "finding_alert_state")
	return NewPGRepo(pool), pool
}

// applyLaterAlters replays, in migration order, every Up statement of a later
// migration that alters one of tables, so the hand-built schema tracks the
// real one instead of freezing at 00001.
func applyLaterAlters(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tables ...string) {
	t.Helper()
	entries, err := migrations.FS.ReadDir("postgres")
	require.NoError(t, err)
	for _, e := range entries {
		if e.Name() == "00001_init.sql" {
			continue
		}
		data, err := migrations.FS.ReadFile("postgres/" + e.Name())
		require.NoError(t, err)
		parts := strings.SplitN(string(data), "-- +goose Up", 2)
		// Comments go before the split: a ';' inside one (00053's does) would
		// otherwise cut the comment and leave its tail glued to the ALTER.
		up := stripSQLComments(strings.SplitN(parts[len(parts)-1], "-- +goose Down", 2)[0])
		for _, stmt := range strings.Split(up, ";") {
			stmt = strings.TrimSpace(stmt)
			for _, table := range tables {
				if strings.HasPrefix(stmt, "ALTER TABLE "+table+" ") {
					_, err := pool.Exec(ctx, stmt)
					require.NoError(t, err, "%s: %s", e.Name(), stmt)
				}
			}
		}
	}
}

func stripSQLComments(stmt string) string {
	var b strings.Builder
	for _, line := range strings.Split(stmt, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "--") {
			continue
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}

func TestBatchCacheConditionalBeginAndCompletion(t *testing.T) {
	repo, pool := batchCacheStore(t)
	ctx := t.Context()
	other := NewPGRepo(pool)
	now := time.Now().UTC().Truncate(time.Microsecond)
	a := Entry{FindingID: "a", InputFP: "old", ContextFP: "context", ScoreBand: "page", EnrichedAt: now, Graph: GraphContext{Exposed: "true", ReachBucket: "direct"}}
	b := a
	b.FindingID = "b"
	require.NoError(t, repo.UpsertBatch(ctx, []Entry{a, b}))
	got, err := repo.GetBatch(ctx, []string{"a", "b", "missing"})
	require.NoError(t, err)
	require.Len(t, got, 2)
	assertCacheEntry(t, a, got["a"])
	expected := []ExpectedEntry{{FindingID: "a", Entry: got["a"], Exists: true}, {FindingID: "b", Entry: got["b"], Exists: true}}
	require.NoError(t, other.InvalidateFingerprints(ctx, []string{"a"}))
	require.ErrorIs(t, repo.BeginBatch(ctx, PendingBatchPrefix+"one", expected), ErrBatchChanged)
	untouched, err := repo.Get(ctx, "b")
	require.NoError(t, err)
	assertCacheEntry(t, b, untouched)
	current, err := repo.Get(ctx, "a")
	require.NoError(t, err)
	require.Empty(t, current.InputFP)
	expected[0].Entry = current
	token := PendingBatchPrefix + "two"
	require.NoError(t, repo.RecordAlert(ctx, AlertState{FindingID: "b", ScoreBand: "page", AlertedAt: now.Add(-60 * 24 * time.Hour)}))
	require.NoError(t, repo.BeginBatch(ctx, token, expected))
	pending, err := repo.Get(ctx, "b")
	require.NoError(t, err)
	require.Equal(t, token, pending.InputFP)
	require.True(t, pending.EnrichedAt.Equal(now), "retain prior measurement history while the marker prevents a freshness skip")
	_, err = repo.PruneAlertStates(ctx, now.Add(-30*24*time.Hour))
	require.NoError(t, err)
	_, err = repo.AlertState(ctx, "b")
	require.NoError(t, err, "pending work must not cause pruning of a previously live alert episode")
	require.NoError(t, other.InvalidateFingerprints(ctx, []string{"a"}))
	a.InputFP = "fresh"
	b.InputFP = "fresh"
	require.NoError(t, repo.CompleteBatch(ctx, token, []Entry{a, b}))
	done, err := repo.GetBatch(ctx, []string{"a", "b"})
	require.NoError(t, err)
	require.Empty(t, done["a"].InputFP)
	assertCacheEntry(t, b, done["b"])
	// A late finalizer cannot replace a newer successful pass.
	a.InputFP = "too-late"
	b.InputFP = "too-late"
	require.NoError(t, repo.CompleteBatch(ctx, token, []Entry{a, b}))
	later, err := repo.Get(ctx, "b")
	require.NoError(t, err)
	require.Equal(t, "fresh", later.InputFP)
}

func TestBatchCacheMissingInsertRaceDoesNotOverwrite(t *testing.T) {
	repo, pool := batchCacheStore(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	key := time.Now().UnixNano() & 0x7fffffff
	// Pause only a pending-token INSERT after its absent-row observation; a
	// concurrent ordinary cache writer can commit before the conflict is checked.
	sql := fmt.Sprintf(`CREATE FUNCTION pause_batch_marker() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF starts_with(NEW.input_fp,'pending-batch:') THEN PERFORM pg_advisory_xact_lock(%d::bigint); END IF;
 RETURN NEW; END $$;
 CREATE TRIGGER pause_marker BEFORE INSERT ON enrich_cache FOR EACH ROW EXECUTE FUNCTION pause_batch_marker();`, key)
	_, err := pool.Exec(ctx, sql)
	require.NoError(t, err)
	guard, err := pool.Acquire(ctx)
	require.NoError(t, err)
	defer guard.Release()
	_, err = guard.Exec(ctx, "SELECT pg_advisory_lock($1)", key)
	require.NoError(t, err)
	defer func() { _, _ = guard.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", key) }()
	result := make(chan error, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				result <- fmt.Errorf("begin panic: %v", p)
			}
		}()
		result <- repo.BeginBatch(ctx, PendingBatchPrefix+"racing", []ExpectedEntry{{FindingID: "absent"}})
	}()
	require.Eventually(t, func() bool {
		var n int
		e := pool.QueryRow(ctx, "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=$1 AND NOT granted", key).Scan(&n)
		return e == nil && n == 1
	}, 5*time.Second, 10*time.Millisecond)
	fresh := Entry{FindingID: "absent", InputFP: "concurrent", EnrichedAt: time.Now().UTC().Truncate(time.Microsecond)}
	require.NoError(t, NewPGRepo(pool).Upsert(ctx, fresh))
	_, err = guard.Exec(ctx, "SELECT pg_advisory_unlock($1)", key)
	require.NoError(t, err)
	select {
	case err := <-result:
		require.ErrorIs(t, err, ErrBatchChanged)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	got, err := repo.Get(ctx, "absent")
	require.NoError(t, err)
	assertCacheEntry(t, fresh, got)
}

func assertCacheEntry(t *testing.T, want, got Entry) {
	t.Helper()
	require.True(t, want.EnrichedAt.Equal(got.EnrichedAt), "same PostgreSQL timestamp instant")
	got.EnrichedAt = want.EnrichedAt
	require.Equal(t, want, got)
}
