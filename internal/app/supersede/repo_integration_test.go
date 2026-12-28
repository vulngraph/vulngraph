//go:build integration

package supersede

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

const pgDSN = "postgres://graph:graph@localhost:5432/graph?sslmode=disable"

// Requires `docker compose up` and applied migrations (graph migrate).
//
// The old finding's suppression, verdict, note, alert state, reasoning and
// code-fix link land on both findings a shared node split into, and a second
// run copies nothing.
func TestPGRepo_CarryCopiesHumanStateOnce(t *testing.T) {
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
		"INSERT INTO finding_suppressions (finding_id, reason, suppressed_by, expires_at) VALUES ($1, 'accepted: not reachable', 'admin@example.com', now() + interval '30 days')",
		"INSERT INTO decision_verdicts (finding_id, verdict, actor, note, fingerprint) VALUES ($1, 'risk_accepted', 'admin@example.com', 'compensating control', 'fp-1')",
		"INSERT INTO finding_alert_state (finding_id, score_band, must_fix_class) VALUES ($1, 'high', 'must_fix')",
		"INSERT INTO reasoning_cache (finding_id, fingerprint, plan_action_class, cove_concerns) VALUES ($1, 'fp-1', 'remediate', ARRAY['a concern'])",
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

	svc := NewService(NewPGRepo(pool))
	pairs := []Pair{{OldID: oldID, NewID: newA}, {OldID: oldID, NewID: newB}}
	got, err := svc.Carry(ctx, pairs)
	require.NoError(t, err)
	require.Equal(t, Carried{Pairs: 2, Suppressions: 1, Verdicts: 2, Notes: 2, AlertStates: 2, Reasoning: 2, CodeFixLinks: 2}, got)

	for _, id := range []string{newA, newB} {
		var verdict, fingerprint string
		require.NoError(t, pool.QueryRow(ctx, "SELECT verdict, fingerprint FROM decision_verdicts WHERE finding_id = $1", id).Scan(&verdict, &fingerprint))
		require.Equal(t, "risk_accepted", verdict)
		require.Equal(t, "fp-1", fingerprint, "the verdict's fingerprint travels with it")
		var band string
		require.NoError(t, pool.QueryRow(ctx, "SELECT score_band FROM finding_alert_state WHERE finding_id = $1", id).Scan(&band))
		require.Equal(t, "high", band, "the new finding starts at the old one's alert high-water mark: no fresh page")
		var concerns []string
		require.NoError(t, pool.QueryRow(ctx, "SELECT cove_concerns FROM reasoning_cache WHERE finding_id = $1", id).Scan(&concerns))
		require.Equal(t, []string{"a concern"}, concerns)
		var notes int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM notes WHERE subject_kind = 'finding' AND subject_id = $1", id).Scan(&notes))
		require.Equal(t, 1, notes, "only the unexpired note is carried")
	}
	var reason string
	require.NoError(t, pool.QueryRow(ctx, "SELECT reason FROM finding_suppressions WHERE finding_id = $1", newA).Scan(&reason))
	require.Equal(t, "accepted: not reachable", reason)
	require.NoError(t, pool.QueryRow(ctx, "SELECT reason FROM finding_suppressions WHERE finding_id = $1", newB).Scan(&reason))
	require.Equal(t, "its own", reason)

	again, err := svc.Carry(ctx, pairs)
	require.NoError(t, err)
	require.Equal(t, Carried{}, again, "a recorded pair copies nothing")
	pending, err := svc.Unrecorded(ctx, pairs)
	require.NoError(t, err)
	require.Empty(t, pending)

	links, err := svc.Links(ctx, oldID)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{newA, newB}, links.SupersededBy)
	links, err = svc.Links(ctx, newA)
	require.NoError(t, err)
	require.Equal(t, []string{oldID}, links.Supersedes)
}

// The reasoning copy names its columns because reasoning_cache holds a
// generated column. A column added to the table without being listed there
// would silently not carry, so this pins the list to the live schema; the
// whole-row copies must never meet a generated column at all.
func TestCarryCopiesEveryReasoningColumn(t *testing.T) {
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	listed := map[string]bool{}
	for _, c := range strings.Split(reasoningCopyColumns, ",") {
		listed[strings.TrimSpace(c)] = true
	}
	rows, err := pool.Query(ctx, `SELECT table_name, column_name, is_generated FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = ANY($1)`,
		[]string{"reasoning_cache", "finding_suppressions", "decision_verdicts", "finding_alert_state", "notes", "code_fix_links"})
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var table, col, generated string
		require.NoError(t, rows.Scan(&table, &col, &generated))
		switch {
		case table == "reasoning_cache" && generated != "NEVER":
			require.False(t, listed[col], "generated column %s must not be copied", col)
		case table == "reasoning_cache":
			require.True(t, listed[col], "reasoning_cache.%s is not carried by CopyReasoningTo: list it in internal/db/queries/supersede.sql", col)
		default:
			require.Equal(t, "NEVER", generated, "%s.%s is generated: its whole-row copy in supersede.sql would fail; name its columns", table, col)
		}
	}
	require.NoError(t, rows.Err())
}

// reasoningCopyColumns mirrors the column list of CopyReasoningTo.
const reasoningCopyColumns = "finding_id, fingerprint, plan_action_class, plan_summary, plan_rationale, outcome, decided_at, confidence_band, confidence_score, effective_n, sample_count, blast_radius, cove_concerns, safety_band, repeat_count, last_repeated_at, escalation_reason, blast_radius_known, context_fingerprint, blast_radius_lower_bound, logic_version, evidence_fingerprint, reuse_fingerprint, queue_priority"
