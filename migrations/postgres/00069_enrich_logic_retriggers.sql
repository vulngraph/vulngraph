-- +goose Up
-- How often the periodic re-enrichment trigger restarted a pass for one
-- LogicVersion that ended without converging. The trigger restarts only the
-- findings still on an older version, and stops (loudly) past a cap, so a pass
-- that cannot converge is never retried forever. A new version resets it.
ALTER TABLE enrich_logic_version ADD COLUMN retrigger_version text NOT NULL DEFAULT '';
ALTER TABLE enrich_logic_version ADD COLUMN retriggers integer NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE enrich_logic_version DROP COLUMN retriggers;
ALTER TABLE enrich_logic_version DROP COLUMN retrigger_version;
