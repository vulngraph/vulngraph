package correlate

import (
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Correlation reads no finding-risk column. Preserve its owned drift overlay
// without joining every observed version to a complete finding-risk generation.
// The declaration input key, clear and observation ordering rules match the
// effective asset view; integration replay covers both set and clear.
const correlationObservations = `SELECT a.id AS id, a.name AS name, a.type AS type,
 a.account_id AS account_id, a.public_ip AS public_ip, a.private_ip AS private_ip,
 a.domain AS domain, a.tags AS tags, a.provider AS provider,
 a.last_seen AS last_seen, a.synced_at AS synced_at,
 if(a.type = 'declared_k8s_workload' AND d.latest_observed_at > toDateTime(0)
    AND d.input_key = concat(JSONExtractString(a.metadata, 'manifest_key'), char(0), JSONExtractString(a.metadata, 'live_type'), char(0), JSONExtractString(a.metadata, 'namespace')),
    if(JSONExtractString(d.patch, 'drift') = '',
       toJSONString(mapFilter((key,value) -> key != 'drift', JSONExtract(a.metadata, 'Map(String,String)'))),
       JSONMergePatch(a.metadata, d.patch)), a.metadata) AS metadata
 FROM assets AS a
 LEFT JOIN (
  SELECT id, argMax(input_key, observed_at) AS input_key,
   argMax(patch, observed_at) AS patch, max(observed_at) AS latest_observed_at
  FROM asset_annotations WHERE source = 'k8s_manifest_drift' GROUP BY id
 ) AS d ON a.id = d.id`

// Project unused payload out BEFORE building latest-row state. A single tuple
// retains one row's fields together while avoiding nine aggregate states per ID.
// This remains one statement with shared storage snapshots. It does not claim
// a committed source generation across different ClickHouse tables.
const projectedCorrelationTuple = `tuple(name,type,account_id,public_ip,private_ip,domain,tags,
  toJSONString(mapFilter((k,v) -> k IN (%s), JSONExtract(metadata, 'Map(String,String)'))))`

const loadViewSelect = `SELECT id,row.1 AS name,row.2 AS type,row.3 AS account_id,
 row.4 AS public_ip,row.5 AS private_ip,row.6 AS domain,row.7 AS tags,row.8 AS metadata
 FROM (
 SELECT id,argMax(` + projectedCorrelationTuple + `,synced_at) AS row
 FROM `
const loadViewFilter = ` WHERE type IN (%s) AND ` + asset.EphemeralLivenessCond + `
 GROUP BY id)`
const loadViewIDFilter = ` WHERE type IN (%s) AND id IN (%s) AND ` + asset.EphemeralLivenessCond + `
 GROUP BY id)`
const loadViewSource = loadViewSelect + `(` + correlationObservations + `)` + loadViewFilter
const loadViewWithoutAnnotations = loadViewSelect + `assets` + loadViewFilter + ` LIMIT ?` + loadViewSettings

// Only manifest declarations can consume this overlay. Other type-scoped reads
// preserve the same observed rows without building or buffering an unused join.
func loadViewForTypesQuery(types []string) string {
	if slices.Contains(types, "declared_k8s_workload") {
		return loadView
	}
	return loadViewWithoutAnnotations
}

// select_sequential_consistency makes the view see every row acknowledged before
// the sweep's version was taken, which the exposure "none" answer relies on.
const loadViewSettings = ` SETTINGS query_plan_join_swap_table='false', select_sequential_consistency=1`
const loadStagedView = loadViewSource + loadViewSettings

func loadStagedForTypesQuery(types []string) string {
	if slices.Contains(types, "declared_k8s_workload") {
		return loadStagedView
	}
	return loadViewSelect + `assets` + loadViewFilter + loadViewSettings
}

// loadStagedForIDsQuery is loadStagedForTypesQuery narrowed to listed IDs.
func loadStagedForIDsQuery(types []string) string {
	source := `assets`
	if slices.Contains(types, "declared_k8s_workload") {
		source = `(` + correlationObservations + `)`
	}
	return loadViewSelect + source + loadViewIDFilter + loadViewSettings
}

// loadStagedReferencingQuery is loadStagedForTypesQuery narrowed to the rows a
// reference condition selects. The condition applies to each asset's latest
// row: applied to observations it would return an older one that still names
// the context row as if it were current.
func loadStagedReferencingQuery(types []string) string {
	source := `assets`
	if slices.Contains(types, "declared_k8s_workload") {
		source = `(` + correlationObservations + `)`
	}
	return loadViewSelect + source + loadViewFilter + ` WHERE %s` + loadViewSettings
}

// Reference conditions read the projected metadata (row.8) the rule itself
// decodes. Only where a value is valid UTF-8 of printable ASCII do trimBoth
// and JSONExtractString provably agree with strings.TrimSpace and
// encoding/json, so any other value selects its row. A row selected without
// need costs its replay; a row missed would lose its edges.
const stagedRefUnprovableKey = ` OR match(JSONExtractString(row.8, ?), '[^ -~]') OR NOT isValidUTF8(JSONExtractString(row.8, ?))`

// stagedRefValueCond: the key holds one ID, compared whole as the rule does.
const stagedRefValueCond = `(JSONExtractString(row.8, ?) IN (%s)` + stagedRefUnprovableKey + `)`

// stagedRefListCond: the key holds IDs as splitValues reads them, split on
// commas and trimmed. A whole element must equal the ID, never a substring.
const stagedRefListCond = `(hasAny(arrayMap(v -> trimBoth(v), splitByChar(',', JSONExtractString(row.8, ?))), [%s])` + stagedRefUnprovableKey + `)`

// stagedRefAccountCond compares the account of the latest row, which is the
// account the snapshot groups the row under.
const stagedRefAccountCond = `row.3 IN (%s)`

// stagedRefPodServiceAccountCond rebuilds serviceAccountIDFor: the pod ID up
// to its first "/pod/", then the trimmed namespace and service account name,
// each "default" when empty.
const stagedRefPodServiceAccountCond = `(position(id, '/pod/') > 1 AND concat(substring(id, 1, position(id, '/pod/') - 1),
 '/namespace/', if(trimBoth(JSONExtractString(row.8, 'namespace')) = '', 'default', trimBoth(JSONExtractString(row.8, 'namespace'))),
 '/serviceaccount/', if(trimBoth(JSONExtractString(row.8, 'service_account')) = '', 'default', trimBoth(JSONExtractString(row.8, 'service_account')))) IN (%s)
 OR match(concat(JSONExtractString(row.8, 'namespace'), JSONExtractString(row.8, 'service_account')), '[^ -~]')
 OR NOT isValidUTF8(concat(JSONExtractString(row.8, 'namespace'), JSONExtractString(row.8, 'service_account'))))`

// selectDNSTargetIDs selects the assets any observation of which carries one
// of the given dnsTargetKeys. It reads observations, not latest rows, so it
// names an asset whose value has since changed as well; the rows are then
// loaded by ID, where the latest one decides. A public_ip or domain that is
// not printable ASCII selects its asset for the reason stagedRefUnprovableKey
// gives.
const selectDNSTargetIDs = `SELECT DISTINCT id FROM assets WHERE type IN (%[1]s) AND (
 hasAny(arrayMap(v -> concat('ip:', trimBoth(v)), splitByChar(',', public_ip)), [%[2]s])
 OR (domain != '' AND concat('domain:', lower(if(endsWith(domain, '.'), substring(domain, 1, length(domain) - 1), domain))) IN (%[2]s))
 OR match(concat(public_ip, domain), '[^ -~]') OR NOT isValidUTF8(concat(public_ip, domain)))`
