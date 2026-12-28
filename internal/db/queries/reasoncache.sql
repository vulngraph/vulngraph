-- name: GetReasoningCache :one
SELECT * FROM reasoning_cache WHERE finding_id = $1;

-- name: ListPendingReasoning :many
-- Decisions awaiting a human governor: parked-for-approval or escalated,
-- ranked by action class before the limit (isolate, destroy, remediate,
-- modify, any other class, then observe) and newest first within a class, so
-- a full scan window cuts observe decisions before any containment or fix.
-- The govern queue composes these with finding context and excludes any
-- finding that already has a verdict. action_class narrows the scan to a
-- single action class (NULL means unfiltered) — filtered server-side, ahead of
-- the limit, so a narrow filter can't be starved by unrelated rows filling the
-- capped scan window (mirrors respond.ListDecisions' filter-before-cap).
SELECT * FROM reasoning_cache
WHERE outcome IN ('parked_for_approval', 'escalated')
  AND (sqlc.narg('action_class')::text IS NULL OR plan_action_class = sqlc.narg('action_class'))
ORDER BY CASE plan_action_class
    WHEN 'isolate' THEN 0 WHEN 'destroy' THEN 1 WHEN 'remediate' THEN 2 WHEN 'modify' THEN 3
    WHEN 'observe' THEN 5 ELSE 4 END,
  decided_at DESC
LIMIT $1;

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
    blast_radius_lower_bound, logic_version, evidence_fingerprint, reuse_fingerprint
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)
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
    logic_version      = EXCLUDED.logic_version;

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
