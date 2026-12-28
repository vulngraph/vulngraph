-- name: UpsertDecisionVerdict :exec
INSERT INTO decision_verdicts (finding_id, cluster_key, verdict, actor, note, fingerprint, created_at)
VALUES ($1, $2, $3, $4, $5, $6, now())
ON CONFLICT (finding_id) DO UPDATE SET
    cluster_key = EXCLUDED.cluster_key,
    verdict     = EXCLUDED.verdict,
    actor       = EXCLUDED.actor,
    note        = EXCLUDED.note,
    fingerprint = EXCLUDED.fingerprint,
    created_at  = EXCLUDED.created_at;

-- name: ListResolvedVerdictsFor :many
-- finding_id + the context fingerprint captured when the verdict was recorded,
-- for the given findings only (primary-key lookups, never the whole table), so
-- the queue can re-surface a resolved finding whose fingerprint has since changed.
SELECT finding_id, fingerprint FROM decision_verdicts
WHERE finding_id = ANY(@finding_ids::text[]);

-- name: CarryDecisionVerdictFrom :execrows
-- Copies a re-keyed finding's standing verdict to the finding that supersedes
-- it (internal/app/supersede), fingerprint included: the reasoning
-- fingerprints hash the re-keyed finding's stable identity
-- (finding.Predecessor), so the verdict still binds. A verdict the new
-- finding already has is kept.
INSERT INTO decision_verdicts (finding_id, cluster_key, verdict, actor, note, created_at, fingerprint)
SELECT @new_id::text, v.cluster_key, v.verdict, v.actor, v.note, v.created_at, v.fingerprint
FROM decision_verdicts v WHERE v.finding_id = @old_id::text
ON CONFLICT DO NOTHING;
