-- +goose Up
-- The evidence a cached decision rests on (reasoncache.EvidenceFingerprint):
-- its fingerprint with the ids that churn while the finding does not (the
-- blast-radius members, the workloads running a package) kept only by kind
-- and count, and without the reasoning LogicVersion. respond.Decide skips
-- logging and notifying a re-reason that reaches the same conclusion on the
-- same evidence, and govern binds approvals and verdicts to it with the
-- conclusion (reasoncache.Binding). '' (a row written before this column)
-- matches nothing, so such a row is logged once more and keeps its approvals
-- bound to its full fingerprint.
ALTER TABLE reasoning_cache ADD COLUMN evidence_fingerprint text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE reasoning_cache DROP COLUMN evidence_fingerprint;
