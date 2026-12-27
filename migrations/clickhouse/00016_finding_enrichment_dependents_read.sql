-- +goose Up
-- dependents_read is what the stored dependents count measured: 'exact',
-- 'floor' (at least that many: a partly modelled type, or a read cut at its
-- cap), or '' when it measured nothing (the read failed, the resource is not
-- in the inventory, the graph does not model what depends on its type, or the
-- collector could not read who relies on it). A list row reads it as
-- dependents_known, the rule the finding context's impact applies, so 0 is
-- never served as "nothing depends on it". Rows enriched before it existed
-- read '' (unknown) until the logic re-enrichment rewrites them.
ALTER TABLE finding_enrichment ADD COLUMN IF NOT EXISTS dependents_read LowCardinality(String) DEFAULT '' AFTER dependents;

-- +goose Down
ALTER TABLE finding_enrichment DROP COLUMN IF EXISTS dependents_read;
