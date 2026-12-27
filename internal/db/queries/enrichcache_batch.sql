-- name: GetEnrichCacheBatch :many
SELECT * FROM enrich_cache WHERE finding_id = ANY(@ids::text[]);

-- name: UpsertEnrichCacheBatch :exec
INSERT INTO enrich_cache (finding_id, input_fp, context_fp, score_band, enriched_at,
                          graph_exposed, graph_privesc, graph_reach, logic_version,
                          field_versions, source, check_id, finding_type)
SELECT unnest(@ids::text[]), unnest(@input_fps::text[]), unnest(@context_fps::text[]),
       unnest(@bands::text[]), unnest(@enriched_ats::timestamptz[]),
       unnest(@exposed::text[]), unnest(@privesc::text[]), unnest(@reach::text[]),
       sqlc.arg(logic_version)::text, unnest(@field_versions::jsonb[]),
       unnest(@sources::text[]), unnest(@check_ids::text[]), unnest(@finding_types::text[])
ON CONFLICT (finding_id) DO UPDATE SET
    logic_version = EXCLUDED.logic_version, field_versions = EXCLUDED.field_versions,
    source = EXCLUDED.source, check_id = EXCLUDED.check_id, finding_type = EXCLUDED.finding_type,
    input_fp = EXCLUDED.input_fp, context_fp = EXCLUDED.context_fp,
    score_band = EXCLUDED.score_band, enriched_at = EXCLUDED.enriched_at,
    graph_exposed = EXCLUDED.graph_exposed, graph_privesc = EXCLUDED.graph_privesc,
    graph_reach = EXCLUDED.graph_reach;

-- name: CompleteEnrichCacheBatch :exec
UPDATE enrich_cache AS current SET
    logic_version=sqlc.arg(logic_version)::text, field_versions=done.field_versions,
    source=done.source, check_id=done.check_id, finding_type=done.finding_type,
    input_fp=done.input_fp, context_fp=done.context_fp,
    score_band=done.score_band, enriched_at=done.enriched_at,
    graph_exposed=done.graph_exposed, graph_privesc=done.graph_privesc, graph_reach=done.graph_reach
FROM (SELECT unnest(@ids::text[]) AS finding_id,
             unnest(@input_fps::text[]) AS input_fp,
             unnest(@context_fps::text[]) AS context_fp,
             unnest(@bands::text[]) AS score_band,
             unnest(@enriched_ats::timestamptz[]) AS enriched_at,
             unnest(@exposed::text[]) AS graph_exposed,
             unnest(@privesc::text[]) AS graph_privesc,
             unnest(@reach::text[]) AS graph_reach,
             unnest(@field_versions::jsonb[]) AS field_versions,
             unnest(@sources::text[]) AS source,
             unnest(@check_ids::text[]) AS check_id,
             unnest(@finding_types::text[]) AS finding_type) AS done
WHERE current.finding_id=done.finding_id AND current.input_fp=sqlc.arg(pending_token)::text;


-- name: LockEnrichCacheBatch :many
SELECT * FROM enrich_cache WHERE finding_id=ANY(@ids::text[]) ORDER BY finding_id FOR UPDATE;

-- name: BeginEnrichCacheBatch :many
INSERT INTO enrich_cache (finding_id,input_fp,context_fp,score_band,enriched_at,graph_exposed,graph_privesc,graph_reach)
SELECT unnest(@ids::text[]),sqlc.arg(pending_token)::text,unnest(@context_fps::text[]),unnest(@bands::text[]),unnest(@enriched_ats::timestamptz[]),
       unnest(@exposed::text[]),unnest(@privesc::text[]),unnest(@reach::text[])
ON CONFLICT (finding_id) DO UPDATE SET
    input_fp=EXCLUDED.input_fp,context_fp=EXCLUDED.context_fp,score_band=EXCLUDED.score_band,
    enriched_at=EXCLUDED.enriched_at,graph_exposed=EXCLUDED.graph_exposed,
    graph_privesc=EXCLUDED.graph_privesc,graph_reach=EXCLUDED.graph_reach
WHERE enrich_cache.finding_id=ANY(@existing_ids::text[])
RETURNING finding_id;
