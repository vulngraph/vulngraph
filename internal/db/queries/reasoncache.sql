-- name: GetReasoningCache :one
SELECT * FROM reasoning_cache WHERE finding_id = $1;

-- name: ListPendingReasoning :many
-- Decisions awaiting a human governor: parked-for-approval or escalated,
-- ranked before the limit by action class (scan_class_rank: isolate, destroy,
-- remediate, modify, any other class, then observe), then by how urgent the
-- finding is (queue_priority, highest first; an unknown one, NULL, ahead of
-- every known one), then oldest first, so a full scan window cuts the least
-- urgent decisions of the lowest class, never an old must-fix one. The
-- after_* arguments are a keyset cursor: the sort key of the last row a
-- previous window read (all NULL for the first window), so a caller can read
-- past the cap. The COALESCE sentinel is reasoncache.UnknownQueuePriority.
-- action_class narrows the scan to a single action class (NULL means
-- unfiltered) — filtered server-side, ahead of the limit, so a narrow filter
-- can't be starved by unrelated rows filling the capped scan window.
SELECT * FROM reasoning_cache
WHERE outcome IN ('parked_for_approval', 'escalated')
  AND (sqlc.narg('action_class')::text IS NULL OR plan_action_class = sqlc.narg('action_class'))
  AND (sqlc.narg('after_finding_id')::text IS NULL OR
       (scan_class_rank, -COALESCE(queue_priority, 1000000), decided_at, finding_id) >
       (sqlc.narg('after_class_rank')::smallint, -sqlc.narg('after_priority')::integer,
        sqlc.narg('after_decided_at')::timestamptz, sqlc.narg('after_finding_id')::text))
ORDER BY scan_class_rank, COALESCE(queue_priority, 1000000) DESC, decided_at, finding_id
LIMIT sqlc.arg('row_limit');

-- name: ListUnprioritizedPending :many
-- Pending decisions written before their queue priority was recorded, for
-- the one-time backfill (govern.Service.BackfillQueuePriorities). Decide
-- writes it on every decision since, so the set only shrinks.
SELECT finding_id FROM reasoning_cache
WHERE outcome IN ('parked_for_approval', 'escalated') AND queue_priority IS NULL
ORDER BY finding_id
LIMIT $1;

-- name: SetReasoningQueuePriorities :exec
-- Stamps the queue priority of decisions written before it was recorded
-- (queue_priority NULL). A known one is left as Decide wrote it.
UPDATE reasoning_cache r SET queue_priority = v.priority
FROM (SELECT unnest(@finding_ids::text[]) AS finding_id, unnest(@priorities::integer[]) AS priority) v
WHERE r.finding_id = v.finding_id AND r.queue_priority IS NULL;

-- name: CountPendingReasoning :many
-- How many decisions await a governor, per action class: what the queue's
-- capped scan is measured against, so a cut is reported, never silent.
SELECT plan_action_class, count(*)::bigint AS n FROM reasoning_cache
WHERE outcome IN ('parked_for_approval', 'escalated')
GROUP BY plan_action_class;

-- name: ListPendingReasoningFor :many
-- The pending decisions of the given findings, whatever the queue's scan
-- window holds: a verdict names its targets, so it must find them all.
SELECT * FROM reasoning_cache
WHERE outcome IN ('parked_for_approval', 'escalated')
  AND finding_id = ANY(@finding_ids::text[]);

-- name: UpsertReasoningCache :exec
INSERT INTO reasoning_cache (
    finding_id, fingerprint, plan_action_class, plan_summary, plan_rationale, outcome,
    confidence_band, confidence_score, effective_n, sample_count, blast_radius, blast_radius_known,
    cove_concerns, decided_at, safety_band, escalation_reason, context_fingerprint,
    blast_radius_lower_bound, logic_version, evidence_fingerprint, reuse_fingerprint, queue_priority
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)
ON CONFLICT (finding_id) DO UPDATE SET
    fingerprint        = EXCLUDED.fingerprint,
    context_fingerprint = EXCLUDED.context_fingerprint,
    reuse_fingerprint  = EXCLUDED.reuse_fingerprint,
    evidence_fingerprint = EXCLUDED.evidence_fingerprint,
    plan_action_class  = EXCLUDED.plan_action_class,
    plan_summary       = EXCLUDED.plan_summary,
    plan_rationale     = EXCLUDED.plan_rationale,
    outcome            = EXCLUDED.outcome,
    confidence_band    = EXCLUDED.confidence_band,
    confidence_score   = EXCLUDED.confidence_score,
    effective_n        = EXCLUDED.effective_n,
    sample_count       = EXCLUDED.sample_count,
    blast_radius       = EXCLUDED.blast_radius,
    blast_radius_known = EXCLUDED.blast_radius_known,
    blast_radius_lower_bound = EXCLUDED.blast_radius_lower_bound,
    cove_concerns      = EXCLUDED.cove_concerns,
    decided_at         = EXCLUDED.decided_at,
    safety_band        = EXCLUDED.safety_band,
    escalation_reason  = EXCLUDED.escalation_reason,
    logic_version      = EXCLUDED.logic_version,
    queue_priority     = EXCLUDED.queue_priority;

-- name: ListStaleReasoning :many
-- Findings whose cached plan was decided under another reasoning logic
-- version than the current one: what the stale-reason sweep re-decides, a
-- bounded window per run. Decisions awaiting a governor come first (a stale
-- card cannot be approved until it is decided again), then oldest decision
-- first.
SELECT finding_id, (outcome IN ('parked_for_approval', 'escalated'))::boolean AS pending
FROM reasoning_cache
WHERE logic_version <> $1
ORDER BY pending DESC, decided_at
LIMIT $2;

-- name: CarryReasoningFrom :execrows
-- Copies a re-keyed finding's decision to the finding that supersedes it
-- (internal/app/supersede). Its fingerprints hash the finding's stable
-- identity (finding.Predecessor), so the first decide after the carry reuses
-- it. scan_class_rank is generated and not listed; the supersede schema test
-- fails when a column is added without being listed here.
INSERT INTO reasoning_cache (finding_id, fingerprint, plan_action_class, plan_summary, plan_rationale, outcome, decided_at, confidence_band, confidence_score, effective_n, sample_count, blast_radius, cove_concerns, safety_band, repeat_count, last_repeated_at, escalation_reason, blast_radius_known, context_fingerprint, blast_radius_lower_bound, logic_version, evidence_fingerprint, reuse_fingerprint, queue_priority)
SELECT @new_id::text, r.fingerprint, r.plan_action_class, r.plan_summary, r.plan_rationale, r.outcome, r.decided_at, r.confidence_band, r.confidence_score, r.effective_n, r.sample_count, r.blast_radius, r.cove_concerns, r.safety_band, r.repeat_count, r.last_repeated_at, r.escalation_reason, r.blast_radius_known, r.context_fingerprint, r.blast_radius_lower_bound, r.logic_version, r.evidence_fingerprint, r.reuse_fingerprint, r.queue_priority
FROM reasoning_cache r WHERE r.finding_id = @old_id::text
ON CONFLICT DO NOTHING;
