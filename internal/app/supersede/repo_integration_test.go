//go:build integration

package supersede_test

import (
	"cmp"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/codefix"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/govern"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/app/supersede"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/internal/db"
)

var pgDSN = cmp.Or(os.Getenv("GRAPH_TEST_PG_DSN"), "postgres://graph:graph@localhost:5432/graph?sslmode=disable")

// Requires `docker compose up` and applied migrations (graph migrate).
//
// The old finding's suppression, verdict, note, alert state, reasoning and
// code-fix link land on both findings a shared node split into, each copied
// by the domain that owns it; the pair is recorded with the old first
// detection, and a second run copies nothing. The suppression arrives
// unreviewed, a row the new finding already had is kept, and an expired note
// stays behind.
func TestCarryCopiesHumanStateOnce(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	stamp := time.Now().Format("150405.000000")
	oldID, newA, newB := "it-old-"+stamp, "it-new-a-"+stamp, "it-new-b-"+stamp
	ids := []string{oldID, newA, newB}
	t.Cleanup(func() {
		for _, q := range []string{
			"DELETE FROM finding_supersessions WHERE old_id = ANY($1)",
			"DELETE FROM finding_suppressions WHERE finding_id = ANY($1)",
			"DELETE FROM decision_verdicts WHERE finding_id = ANY($1)",
			"DELETE FROM finding_alert_state WHERE finding_id = ANY($1)",
			"DELETE FROM reasoning_cache WHERE finding_id = ANY($1)",
			"DELETE FROM code_fix_links WHERE finding_id = ANY($1)",
			"DELETE FROM notes WHERE subject_kind = 'finding' AND subject_id = ANY($1)",
		} {
			_, err := pool.Exec(ctx, q, ids)
			require.NoError(t, err)
		}
	})
	for _, q := range []string{
		"INSERT INTO finding_suppressions (finding_id, reason, suppressed_by, expires_at, last_reviewed_at, reviewed_by) VALUES ($1, 'accepted: not reachable', 'admin@example.com', now() + interval '30 days', now(), 'admin@example.com')",
		"INSERT INTO decision_verdicts (finding_id, verdict, actor, note, fingerprint) VALUES ($1, 'risk_accepted', 'admin@example.com', 'compensating control', 'fp-1')",
		"INSERT INTO finding_alert_state (finding_id, score_band, must_fix_class) VALUES ($1, 'high', 'must_fix')",
		"INSERT INTO reasoning_cache (finding_id, fingerprint, plan_action_class, cove_concerns, evidence_fingerprint) VALUES ($1, 'fp-1', 'remediate', ARRAY['a concern'], 'ev-1')",
		"INSERT INTO code_fix_links (finding_id, asset_id, repo, pr_number, pr_url, gate, agent, linked_by) VALUES ($1, 'pkg:deb/debian/x@1', 'example-org/app', 7, 'https://example.com/pr/7', 'pr_review', 'key:1', 'admin@example.com')",
		"INSERT INTO notes (subject_kind, subject_id, body, author, author_kind, status, expires_at) VALUES ('finding', $1, 'tracked in the base image rebuild', 'admin@example.com', 'person', 'confirmed', now() + interval '30 days')",
		"INSERT INTO notes (subject_kind, subject_id, body, author, author_kind, status, expires_at) VALUES ('finding', $1, 'expired', 'admin@example.com', 'person', 'confirmed', now() - interval '1 day')",
	} {
		_, err := pool.Exec(ctx, q, oldID)
		require.NoError(t, err)
	}
	// newB already has its own suppression: a person acted on it, so it stays.
	_, err = pool.Exec(ctx, "INSERT INTO finding_suppressions (finding_id, reason, suppressed_by, expires_at) VALUES ($1, 'its own', 'other@example.com', now() + interval '1 day')", newB)
	require.NoError(t, err)

	svc := supersede.NewService(supersede.NewPGRepo(pool),
		supersede.NamedCarrier{Name: "suppression", Carrier: suppress.NewPGRepo(pool)},
		supersede.NamedCarrier{Name: "verdict", Carrier: govern.NewPGRepo(pool)},
		supersede.NamedCarrier{Name: "notes", Carrier: note.NewPGRepo(pool)},
		supersede.NamedCarrier{Name: "alert_state", Carrier: enrichcache.NewPGRepo(pool)},
		supersede.NamedCarrier{Name: "reasoning", Carrier: reasoncache.NewPGRepo(pool)},
		supersede.NamedCarrier{Name: "code_fix_links", Carrier: codefix.NewPGRepo(pool)},
	)
	first := time.Now().Add(-60 * 24 * time.Hour).UTC().Truncate(time.Microsecond)
	pairs := []supersede.Pair{{OldID: oldID, NewID: newA}, {OldID: oldID, NewID: newB}}
	got, failed := svc.Carry(ctx, pairs, map[string]time.Time{oldID: first})
	require.Empty(t, failed)
	require.Equal(t, 2, got.Pairs)
	require.Equal(t, map[string]int64{"suppression": 1, "verdict": 2, "notes": 2, "alert_state": 2, "reasoning": 2, "code_fix_links": 2}, got.Rows)

	for _, id := range []string{newA, newB} {
		var verdict, fingerprint string
		require.NoError(t, pool.QueryRow(ctx, "SELECT verdict, fingerprint FROM decision_verdicts WHERE finding_id = $1", id).Scan(&verdict, &fingerprint))
		require.Equal(t, "risk_accepted", verdict)
		require.Equal(t, "fp-1", fingerprint, "the verdict's fingerprint travels with it")
		var band string
		require.NoError(t, pool.QueryRow(ctx, "SELECT score_band FROM finding_alert_state WHERE finding_id = $1", id).Scan(&band))
		require.Equal(t, "high", band, "the new finding starts at the old one's alert high-water mark: no fresh page")
		var concerns []string
		var evidence string
		require.NoError(t, pool.QueryRow(ctx, "SELECT cove_concerns, evidence_fingerprint FROM reasoning_cache WHERE finding_id = $1", id).Scan(&concerns, &evidence))
		require.Equal(t, []string{"a concern"}, concerns)
		require.Equal(t, "ev-1", evidence)
		var notes int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM notes WHERE subject_kind = 'finding' AND subject_id = $1", id).Scan(&notes))
		require.Equal(t, 1, notes, "only the unexpired note is carried")
	}
	var reason string
	var reviewed *time.Time
	require.NoError(t, pool.QueryRow(ctx, "SELECT reason, last_reviewed_at FROM finding_suppressions WHERE finding_id = $1", newA).Scan(&reason, &reviewed))
	require.Equal(t, "accepted: not reachable", reason)
	require.Nil(t, reviewed, "a carried suppression is this finding's to review")
	require.NoError(t, pool.QueryRow(ctx, "SELECT reason FROM finding_suppressions WHERE finding_id = $1", newB).Scan(&reason))
	require.Equal(t, "its own", reason)

	// A second run, even one that skips the record check, copies nothing:
	// every copy is idempotent on its own.
	again, failed := svc.Carry(ctx, pairs, map[string]time.Time{oldID: first})
	require.Empty(t, failed)
	for name, n := range again.Rows {
		require.Zero(t, n, "%s copied again", name)
	}
	pending, seeds, err := svc.Lookup(ctx, pairs)
	require.NoError(t, err)
	require.Empty(t, pending)
	require.True(t, first.Equal(seeds[newA]), "the old first detection is recorded with the pair")

	links, err := svc.Links(ctx, oldID)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{newA, newB}, links.SupersededBy)
	links, err = svc.Links(ctx, newA)
	require.NoError(t, err)
	require.Equal(t, []string{oldID}, links.Supersedes)

	require.NoError(t, svc.MarkNoPredecessor(ctx, []string{"it-orphan-" + stamp}))
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM finding_supersession_checks WHERE new_id = $1", "it-orphan-"+stamp)
	})
	pending, _, err = svc.Lookup(ctx, []supersede.Pair{{OldID: "it-x-" + stamp, NewID: "it-orphan-" + stamp}})
	require.NoError(t, err)
	require.Empty(t, pending, "a new finding marked as having no predecessor is not looked up again")
}

// carryQuery matches each owning domain's Carry*From query and its INSERT
// column list.
var carryQuery = regexp.MustCompile(`(?s)-- name: (Carry\w+From) :execrows.*?INSERT INTO (\w+) \(([^)]*)\)`)

// Each Carry*From names its columns. A column added to a carried table
// without being listed there would silently not carry, and a generated or
// identity column listed would fail every carry, so the lists are pinned to
// the live schema. The unique constraints beyond the primary key are named,
// because ON CONFLICT DO NOTHING skips a copy that would violate them.
func TestCarryQueriesListEveryColumn(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	files, err := filepath.Glob("../../db/queries/*.sql")
	require.NoError(t, err)
	listed := map[string]map[string]bool{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		require.NoError(t, err)
		for _, m := range carryQuery.FindAllStringSubmatch(string(raw), -1) {
			cols := map[string]bool{}
			for _, c := range strings.Split(m[3], ",") {
				cols[strings.TrimSpace(c)] = true
			}
			listed[m[2]] = cols
		}
	}
	tables := []string{"finding_suppressions", "decision_verdicts", "notes", "finding_alert_state", "reasoning_cache", "code_fix_links"}
	for _, table := range tables {
		require.Contains(t, listed, table, "no Carry*From copies %s", table)
	}
	rows, err := pool.Query(ctx, `SELECT table_name, column_name, is_generated, is_identity FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = ANY($1)`, tables)
	require.NoError(t, err)
	defer rows.Close()
	seen := map[string]map[string]bool{}
	for rows.Next() {
		var table, col, generated, identity string
		require.NoError(t, rows.Scan(&table, &col, &generated, &identity))
		if seen[table] == nil {
			seen[table] = map[string]bool{}
		}
		seen[table][col] = true
		if generated != "NEVER" || identity == "YES" {
			require.False(t, listed[table][col], "%s.%s is generated or an identity: it cannot be copied", table, col)
			continue
		}
		require.True(t, listed[table][col], "%s.%s is not carried: list it in the table's Carry*From query", table, col)
	}
	require.NoError(t, rows.Err())
	for table, cols := range listed {
		for col := range cols {
			require.True(t, seen[table][col], "%s.%s is listed but not in the schema", table, col)
		}
	}

	idx, err := pool.Query(ctx, `SELECT tablename, indexname FROM pg_indexes
		WHERE schemaname = current_schema() AND tablename = ANY($1) AND indexdef LIKE 'CREATE UNIQUE%' AND indexname NOT LIKE '%_pkey'`, tables)
	require.NoError(t, err)
	defer idx.Close()
	var unique []string
	for idx.Next() {
		var table, name string
		require.NoError(t, idx.Scan(&table, &name))
		unique = append(unique, table+"."+name)
	}
	require.NoError(t, idx.Err())
	require.ElementsMatch(t, []string{
		"code_fix_links.code_fix_links_finding_id_repo_pr_number_key", // per finding: a copy never meets it
		"code_fix_links.code_fix_links_proposal_uq",                   // a proposal's link stays with its finding
	}, unique, "a new unique constraint on a carried table: decide whether a copy may meet it")
}
