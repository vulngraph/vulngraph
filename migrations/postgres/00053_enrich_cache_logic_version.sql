-- +goose Up
-- The enrichment LogicVersion each cached fingerprint was computed under. The
-- fingerprint is a hash, so the version it carries cannot be read back from
-- it; without this column nothing can say how many findings still serve the
-- verdict of an older version. Rows written before it read '' (unknown, so
-- stale until re-enriched).
ALTER TABLE enrich_cache ADD COLUMN logic_version text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE enrich_cache DROP COLUMN logic_version;
