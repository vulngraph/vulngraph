-- +goose Up
-- Per-field logic versions (ADR 116). field_versions is the version of each
-- enrichment field a cached verdict was computed under; source, check_id and
-- finding_type are the key a scoped bump matches the finding on. A row
-- written before reads '{}' and empty keys: version 1 of every baseline field
-- under the logic_version it holds, and a key that matches every scope, so a
-- scoped bump never skips it.
ALTER TABLE enrich_cache ADD COLUMN field_versions jsonb NOT NULL DEFAULT '{}';
ALTER TABLE enrich_cache ADD COLUMN source text NOT NULL DEFAULT '';
ALTER TABLE enrich_cache ADD COLUMN check_id text NOT NULL DEFAULT '';
ALTER TABLE enrich_cache ADD COLUMN finding_type text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE enrich_cache DROP COLUMN finding_type;
ALTER TABLE enrich_cache DROP COLUMN check_id;
ALTER TABLE enrich_cache DROP COLUMN source;
ALTER TABLE enrich_cache DROP COLUMN field_versions;
