-- name: GetEnrichCache :one
SELECT * FROM enrich_cache WHERE finding_id = $1;

-- name: UpsertEnrichCache :exec
INSERT INTO enrich_cache (finding_id, input_fp, context_fp, score_band, enriched_at,
                          graph_exposed, graph_privesc, graph_reach, logic_version,
                          field_versions, source, check_id, finding_type)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
ON CONFLICT (finding_id) DO UPDATE SET
    logic_version  = EXCLUDED.logic_version,
    field_versions = EXCLUDED.field_versions,
    source         = EXCLUDED.source,
    check_id       = EXCLUDED.check_id,
    finding_type   = EXCLUDED.finding_type,
    input_fp       = EXCLUDED.input_fp,
    context_fp     = EXCLUDED.context_fp,
    score_band     = EXCLUDED.score_band,
    enriched_at    = EXCLUDED.enriched_at,
    graph_exposed  = EXCLUDED.graph_exposed,
    graph_privesc  = EXCLUDED.graph_privesc,
    graph_reach    = EXCLUDED.graph_reach;

-- name: CountStaleLogicEnrichCache :one
-- Cached entries of open findings (a fingerprint: a resolved or vanished
-- finding's is cleared) whose verdict was computed under another global
-- @logic_version, or under a version of some field in @bumps other than the
-- one the finding's key is computed under now (ADR 116). @bumps is every
-- bump of the fields counted (enrichcache bumpsJSON); a field's version for
-- a row is the newest bump whose scope matches the row's key, and an empty
-- key (a row written before keys were) matches every scope. A row written
-- before per-field versions ('{}') holds version 1 of every baseline field.
SELECT count(*) FROM enrich_cache c
WHERE c.input_fp <> '' AND (c.logic_version <> @logic_version::text OR EXISTS (
    SELECT 1 FROM (
        SELECT b.field, max(b.version) AS want, bool_or(b.baseline) AS baseline
        FROM jsonb_to_recordset(@bumps::jsonb) AS b(field text, version int, baseline bool, every bool, sources text[], check_ids text[], types text[])
        WHERE b.every OR c.source = '' OR c.source = ANY(b.sources) OR c.check_id = ANY(b.check_ids) OR c.finding_type = ANY(b.types)
        GROUP BY b.field
    ) w
    WHERE coalesce((c.field_versions ->> w.field)::int,
                   CASE WHEN c.field_versions = '{}'::jsonb AND w.baseline THEN 1 ELSE 0 END) <> w.want));

-- name: ListStaleLogicEnrichCache :many
-- The ids CountStaleLogicEnrichCache counts, in id order after @after_id;
-- with a @band, only those whose stored verdict is in that score band.
SELECT c.finding_id FROM enrich_cache c
WHERE c.input_fp <> '' AND c.finding_id > @after_id::text
  AND (@band::text = '' OR c.score_band = @band::text)
  AND (c.logic_version <> @logic_version::text OR EXISTS (
    SELECT 1 FROM (
        SELECT b.field, max(b.version) AS want, bool_or(b.baseline) AS baseline
        FROM jsonb_to_recordset(@bumps::jsonb) AS b(field text, version int, baseline bool, every bool, sources text[], check_ids text[], types text[])
        WHERE b.every OR c.source = '' OR c.source = ANY(b.sources) OR c.check_id = ANY(b.check_ids) OR c.finding_type = ANY(b.types)
        GROUP BY b.field
    ) w
    WHERE coalesce((c.field_versions ->> w.field)::int,
                   CASE WHEN c.field_versions = '{}'::jsonb AND w.baseline THEN 1 ELSE 0 END) <> w.want))
ORDER BY c.finding_id
LIMIT @lim::int;

-- name: CountBackfillEnrichCache :one
-- Cached entries of open findings on the current global @logic_version whose
-- version of a backfilled field in @bumps is not the one their key is
-- computed under now: the rows a backfill of that field still has to fill.
-- A row on another global version is re-scored instead (StaleLogic).
SELECT count(*) FROM enrich_cache c
WHERE c.input_fp <> '' AND c.logic_version = @logic_version::text AND EXISTS (
    SELECT 1 FROM (
        SELECT b.field, max(b.version) AS want, bool_or(b.baseline) AS baseline
        FROM jsonb_to_recordset(@bumps::jsonb) AS b(field text, version int, baseline bool, every bool, sources text[], check_ids text[], types text[])
        WHERE b.every OR c.source = '' OR c.source = ANY(b.sources) OR c.check_id = ANY(b.check_ids) OR c.finding_type = ANY(b.types)
        GROUP BY b.field
    ) w
    WHERE coalesce((c.field_versions ->> w.field)::int,
                   CASE WHEN c.field_versions = '{}'::jsonb AND w.baseline THEN 1 ELSE 0 END) <> w.want);

-- name: ListBackfillEnrichCache :many
-- The ids CountBackfillEnrichCache counts, in id order after @after_id.
SELECT c.finding_id FROM enrich_cache c
WHERE c.input_fp <> '' AND c.logic_version = @logic_version::text AND c.finding_id > @after_id::text AND EXISTS (
    SELECT 1 FROM (
        SELECT b.field, max(b.version) AS want, bool_or(b.baseline) AS baseline
        FROM jsonb_to_recordset(@bumps::jsonb) AS b(field text, version int, baseline bool, every bool, sources text[], check_ids text[], types text[])
        WHERE b.every OR c.source = '' OR c.source = ANY(b.sources) OR c.check_id = ANY(b.check_ids) OR c.finding_type = ANY(b.types)
        GROUP BY b.field
    ) w
    WHERE coalesce((c.field_versions ->> w.field)::int,
                   CASE WHEN c.field_versions = '{}'::jsonb AND w.baseline THEN 1 ELSE 0 END) <> w.want)
ORDER BY c.finding_id
LIMIT @lim::int;

-- name: MarkBackfilledEnrichCache :execrows
-- Records that a backfill filled @field at @version for each finding. A row
-- written before per-field versions ('{}') first takes the @baseline vector
-- it implicitly holds, so its other fields keep reading version 1. A row a
-- re-score rewrote since holds that version already; a row on another global
-- version is left for the re-score.
UPDATE enrich_cache SET field_versions = jsonb_set(
        CASE WHEN field_versions = '{}'::jsonb THEN @baseline::jsonb ELSE field_versions END,
        ARRAY[@field::text], to_jsonb(@version::int))
WHERE finding_id = ANY(@finding_ids::text[]) AND logic_version = @logic_version::text;

-- name: InvalidateEnrichFingerprints :exec
-- Forces the next enrich of each finding past the change-gate while keeping
-- the rest of the row: the stored graph context (carry-forward on a failed
-- read) and score band survive.
UPDATE enrich_cache SET input_fp = '' WHERE finding_id = ANY(@finding_ids::text[]);

-- name: GetFindingAlertState :one
SELECT * FROM finding_alert_state WHERE finding_id = $1;

-- name: UpsertFindingAlertState :exec
-- Keeps the high-water mark under concurrent writers: the band never moves
-- down and must_fix, once recorded, stays.
INSERT INTO finding_alert_state (finding_id, score_band, must_fix_class, alerted_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (finding_id) DO UPDATE SET
    score_band = CASE
        WHEN coalesce(array_position(ARRAY['monitor','pipeline','high','page'], EXCLUDED.score_band), 0)
           > coalesce(array_position(ARRAY['monitor','pipeline','high','page'], finding_alert_state.score_band), 0)
        THEN EXCLUDED.score_band ELSE finding_alert_state.score_band END,
    must_fix_class = CASE
        WHEN finding_alert_state.must_fix_class = 'must_fix' THEN finding_alert_state.must_fix_class
        ELSE EXCLUDED.must_fix_class END,
    alerted_at = EXCLUDED.alerted_at;

-- name: DeleteFindingAlertStates :exec
-- A resolved finding's alert history ends with it: its regression is a new
-- episode that must alert again.
DELETE FROM finding_alert_state WHERE finding_id = ANY(@finding_ids::text[]);

-- name: PruneFindingAlertStates :execrows
-- Drops alert state for findings no longer being enriched (gone without a
-- resolve, e.g. aged out by TTL): every open finding is re-enriched at least
-- once per freshness backstop, so a cache row this old is not an open finding.
DELETE FROM finding_alert_state a
WHERE a.alerted_at < @older_than::timestamptz
  AND NOT EXISTS (
    SELECT 1 FROM enrich_cache c
    WHERE c.finding_id = a.finding_id AND c.enriched_at >= @older_than::timestamptz
  );


-- name: GetEnrichLogicVersion :one
-- The logic a finding's stored verdict was computed under: the global
-- version ('' when it predates versions being recorded), the per-field
-- versions and the key they are matched on. No row: never scored.
SELECT logic_version, field_versions, source, check_id, finding_type
FROM enrich_cache WHERE finding_id = @finding_id::text;

-- name: RecordEnrichCacheKey :execrows
-- Stores the key of a row written before keys were (source ''), when the
-- change gate has just found its verdict current: its fingerprint still
-- matches @input_fp, so its re-scored fields are at the @verdict versions
-- its key is computed under. A row written before per-field versions ('{}')
-- first takes the @baseline vector it implicitly holds.
UPDATE enrich_cache SET source = @source::text, check_id = @check_id::text, finding_type = @finding_type::text,
    field_versions = (CASE WHEN field_versions = '{}'::jsonb THEN @baseline::jsonb ELSE field_versions END) || @verdict::jsonb
WHERE finding_id = @finding_id::text AND source = '' AND input_fp = @input_fp::text AND logic_version = @logic_version::text;

-- name: CarryAlertStateFrom :execrows
-- Copies a re-keyed finding's alert high-water mark to the finding that
-- supersedes it (internal/app/supersede), so it does not page again at the
-- urgency the old one already alerted at. A mark the new finding already has
-- is kept.
INSERT INTO finding_alert_state (finding_id, score_band, must_fix_class, alerted_at)
SELECT @new_id::text, a.score_band, a.must_fix_class, a.alerted_at
FROM finding_alert_state a WHERE a.finding_id = @old_id::text
ON CONFLICT DO NOTHING;
