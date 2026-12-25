package asset

// derivedVersionsByIDs is asset_versions_with_derivations (ClickHouse migration
// 00005) narrowed to listed ids on every side of its joins. A WHERE on the view
// reaches assets but not the view's join subqueries, so every lookup by id
// aggregated the whole pinned asset_finding_risk generation and every drift
// annotation. Here each subquery reads only the listed ids through its own
// key or idx_id. Columns, the greatest(risk_score) rule and the drift patch
// are the view's, unchanged.
//
// %[1]s is a db.CHIn placeholder list, used three times: bind its arguments
// with derivedIDArgs.
const derivedVersionsByIDs = `SELECT a.id AS id,
 a.name AS name,
 a.type AS type,
 a.provider AS provider,
 a.region AS region,
 a.account_id AS account_id,
 a.endpoint AS endpoint,
 a.public_ip AS public_ip,
 a.private_ip AS private_ip,
 a.domain AS domain,
 a.tags AS tags,
 a.discovered_at AS discovered_at,
 a.first_discovered_at AS first_discovered_at,
 a.last_seen AS last_seen,
 a.synced_at AS synced_at,
 greatest(a.risk_score, r.risk_score) AS risk_score,
 if(a.type = 'declared_k8s_workload' AND d.latest_observed_at > toDateTime(0)
    AND d.input_key = concat(JSONExtractString(a.metadata, 'manifest_key'), char(0), JSONExtractString(a.metadata, 'live_type'), char(0), JSONExtractString(a.metadata, 'namespace')),
    if(JSONExtractString(d.patch, 'drift') = '',
       toJSONString(mapFilter((key,value) -> key != 'drift', JSONExtract(a.metadata, 'Map(String,String)'))),
       JSONMergePatch(a.metadata, d.patch)), a.metadata) AS metadata
FROM assets AS a
LEFT JOIN (
 SELECT id, max(risk_score) AS risk_score, generation FROM asset_finding_risk
 WHERE id != '' AND id IN (%[1]s)
  AND (generation,digest) = (SELECT max((generation,digest)) FROM asset_finding_risk WHERE id='' AND pinned=1)
 GROUP BY id,generation
) AS r ON a.id = r.id
LEFT JOIN (
 SELECT id, argMax(input_key, observed_at) AS input_key,
  argMax(patch, observed_at) AS patch, max(observed_at) AS latest_observed_at
 FROM asset_annotations WHERE source = 'k8s_manifest_drift' AND id IN (%[1]s) GROUP BY id
) AS d ON a.id = d.id
WHERE a.id IN (%[1]s)`

// selectAssetsByIDs reads the current row for each listed id (GetAsset, ByIDs).
const selectAssetsByIDs = assetArgMaxColumns + ` FROM (` + derivedVersionsByIDs + `) GROUP BY id`

// derivedIDArgs binds one id list to each of derivedVersionsByIDs' three
// placeholder lists, in the order they appear in the query.
func derivedIDArgs(ids []any) []any {
	out := make([]any, 0, 3*len(ids))
	for range 3 {
		out = append(out, ids...)
	}
	return out
}
