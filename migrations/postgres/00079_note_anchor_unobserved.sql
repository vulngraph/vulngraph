-- +goose Up
ALTER TABLE notes DROP CONSTRAINT IF EXISTS notes_relation_check;
ALTER TABLE notes ADD CONSTRAINT notes_relation_check CHECK (relation IN (
    'note', 'deploys_from', 'module_source', 'accountable_team', 'reviewers',
    'runbook', 'tracker', 'escalation', 'ground_rule', 'environment'));
ALTER TABLE note_anchor_checks DROP CONSTRAINT IF EXISTS note_anchor_checks_state_check;
ALTER TABLE note_anchor_checks ADD CONSTRAINT note_anchor_checks_state_check
    CHECK (state IN ('fresh', 'contradicted', 'missing', 'unknown', 'unobserved'));

-- +goose Down
-- Rolling back requires environment claims to be removed or migrated first;
-- restoring the old constraint refuses the rollback rather than losing them.
ALTER TABLE notes DROP CONSTRAINT IF EXISTS notes_relation_check;
ALTER TABLE notes ADD CONSTRAINT notes_relation_check CHECK (relation IN (
    'note', 'deploys_from', 'module_source', 'accountable_team', 'reviewers',
    'runbook', 'tracker', 'escalation', 'ground_rule'));
-- Older versions cannot interpret unobserved: fall back to unknown, not fresh.
UPDATE note_anchor_checks SET state = 'unknown', changed_at = now() WHERE state = 'unobserved';
ALTER TABLE note_anchor_checks DROP CONSTRAINT IF EXISTS note_anchor_checks_state_check;
ALTER TABLE note_anchor_checks ADD CONSTRAINT note_anchor_checks_state_check
    CHECK (state IN ('fresh', 'contradicted', 'missing', 'unknown'));
