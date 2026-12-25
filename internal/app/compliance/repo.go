package compliance

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/db"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// inventorySamples returns one representative live asset per distinct
// (provider, type, evidence) among the given types (%[1]s). evidence is the
// asset's metadata projected onto the evidence keys (%[2]s) and reduced to
// what evaluability reads (compliance.EvidenceSpec): a key's presence always,
// its value only where a check or ciem.Graded reads it — a value key
// (privilege_tier), a probe-set key on an asset missing another key of that
// set, and for an AWS security group's ingress/egress whether the rule list
// decodes. Any other value becomes ”, so assets differing only in a policy
// document or a rule list collapse into one sample; the whole reduced
// projection is the group key, so every member of a group answers
// evaluability identically and the result cannot change with read order.
//
// OCI security list and network security group rule lists (ingress, egress)
// are reduced the same way: a JSON array collapses to '[]', anything else stays
// raw so the Go decoder still sees an unreadable list as unreadable.
//
// sgRulesDecodable is deliberately stricter than encoding/json: it collapses a
// rule list to '[]' only when every rule is an object of exactly the
// sgIngressRule fields with their JSON types, and leaves anything else raw for
// the Go decoder to judge. A raw value costs one extra sample; a wrongly
// collapsed one would read an unreadable rule list as observed.
//
// argMax per id, not FINAL: the read is filtered (type IN), and a filtered
// FINAL is the CLAUDE.md anti-pattern. The inner aggregates are aliased to
// fresh names and RE-PROJECTED as type/last_seen/metadata immediately before
// the WHERE, so InventoryReadCond's column references resolve against the
// latest version of each asset (the shadowing hazard documented at
// asset.EphemeralLivenessCond), and no aggregate is aliased to its own
// argument's name (ClickHouse's ILLEGAL_AGGREGATION). type is filtered again
// after argMax: an asset whose latest type is outside the set is not sampled.
//
// Each sample also counts the live assets of its shape and names up to
// maxSampleIDs of them (whichever ClickHouse reads first), so a check that
// cannot evaluate a shape can say which assets it is missing evidence on.
//
// An asset row its connector's latest successful sync did not see is not
// inventory: spec.Sweeps binds as two parallel arrays (connector IDs, then
// each one's cutoff in Unix seconds), and a row whose latest
// prov_connector_id is among them with a last_seen before that cutoff is
// left out. A row naming no listed connector stays (nothing says it is gone).
// A row in a region its connector's sync leaves out (a third parallel array,
// each sweep's unread regions) stays too when its region's scope read it
// (asset.MetaReadScope): that sync never read it, so it is not gone, but it
// is not current evidence either, so its sample is marked unread and gives
// no check evaluated credit. A globally listed row there (an S3 bucket) was
// read whatever its region, so one the sweep no longer returns is swept.
//
// A row in a region an admin excluded from its connector (spec.Excluded, two
// parallel arrays: each connector's excluded regions, then the connector IDs)
// is unread too, whichever scope read it and whether or not the connector is
// swept: compliance leaves that region's findings out, so a fresh, globally
// listed bucket there must not vouch for a check its findings cannot fail.
// An unread sample also groups by its region (Sample.Region), so a check that
// only such rows reach can name the regions.
//
// Placeholders bind in text order: value keys, probe providers, probe types,
// probe key sets, the excluded regions and their connectors, the evidence
// keys, then the type set twice, then the sweep connectors, cutoffs and
// unread regions.
//
// Not a const: it concatenates asset.InventoryReadCond, a package-level var.
var inventorySamples = `SELECT provider, type,
		arrayMap(kv -> kv.1, evidence) AS evidence_keys,
		arrayMap(kv -> kv.2, evidence) AS evidence_values,
		count() AS members,
		groupArray(` + maxSampleIDsSQL + `)(id) AS member_ids,
		unread, unread_region
	FROM (
		SELECT id, provider, type, unread, unread_region,
			arrayMap(kv -> (kv.1, multiIf(
				kv.1 = 'permissions', if(kv.2 = '', '', 'observed'),
				has(CAST(? AS Array(String)), kv.1), kv.2,
				arrayExists((pp, pt, pk) -> pp = provider AND (pt = '' OR pt = type) AND has(pk, kv.1) AND NOT hasAll(present, pk),
					CAST(? AS Array(String)), CAST(? AS Array(String)), CAST(? AS Array(Array(String)))), kv.2,
				provider = 'aws' AND type = 'security_group' AND kv.1 IN ('ingress', 'egress'), if(` + sgRulesDecodable + `, '[]', kv.2),
				provider = 'oci' AND kv.1 IN ('ingress', 'egress'), if(isValidJSON(kv.2) AND JSONType(kv.2) = 'Array', '[]', kv.2),
				'')), raw) AS evidence
		FROM (
			SELECT id, provider, type, raw, arrayMap(kv -> kv.1, raw) AS present,
				toUInt8(unseen OR has(CAST(? AS Array(Array(String)))[indexOf(CAST(? AS Array(String)), connector_id)], region)) AS unread,
				if(unread = 1, region, '') AS unread_region
			FROM (
				SELECT id, provider, type, region,
					JSONExtractString(metadata, 'prov_connector_id') AS connector_id,
					sweep != 0 AND NOT seen AS unseen,
					arraySort(arrayFilter(kv -> has([%[2]s], kv.1), JSONExtractKeysAndValues(metadata, 'String'))) AS raw
				FROM (
					SELECT id, asset_provider AS provider, asset_type AS type, latest_seen AS last_seen, asset_md AS metadata,
						asset_region AS region FROM (
						SELECT id,
							argMax(provider, synced_at) AS asset_provider,
							argMax(type, synced_at) AS asset_type,
							argMax(metadata, synced_at) AS asset_md,
							argMax(region, synced_at) AS asset_region,
							max(last_seen) AS latest_seen
						FROM assets
						WHERE type IN (%[1]s)
						GROUP BY id
					)
				)
				WHERE type IN (%[1]s) AND ` + asset.InventoryReadCond + `
					AND ((indexOf(CAST(? AS Array(String)), JSONExtractString(metadata, 'prov_connector_id')) AS sweep) = 0
						OR (toUnixTimestamp(last_seen) >= CAST(? AS Array(Int64))[sweep] AS seen)
						OR (has(CAST(? AS Array(Array(String)))[sweep], region)
							AND JSONExtractString(metadata, '` + asset.MetaReadScope + `') = '` + asset.ReadScopeRegion + `'))
			)
		)
	)
	GROUP BY provider, type, evidence, unread, unread_region`

// sgRulesDecodable holds when kv.2 is a rule list checks.decodeSGRules
// provably accepts: empty, or a JSON array of objects whose keys are distinct
// sgIngressRule fields (exact spelling — encoding/json also matches other
// casings, which this leaves raw), protocol a string, ports int32 integers,
// cidrs an array of strings; null is allowed wherever encoding/json skips it.
const sgRulesDecodable = `(kv.2 = '' OR (isValidJSON(kv.2) AND JSONType(kv.2) = 'Array' AND arrayAll(e ->
				JSONType(e) = 'Object'
				AND arrayAll(k -> k IN ('protocol', 'from_port', 'to_port', 'cidrs'), JSONExtractKeys(e))
				AND length(JSONExtractKeys(e)) = length(arrayDistinct(JSONExtractKeys(e)))
				AND JSONType(e, 'protocol') IN ('Null', 'String')
				AND (JSONType(e, 'from_port') = 'Null' OR (JSONType(e, 'from_port') = 'Int64' AND JSONExtractInt(e, 'from_port') BETWEEN -2147483648 AND 2147483647))
				AND (JSONType(e, 'to_port') = 'Null' OR (JSONType(e, 'to_port') = 'Int64' AND JSONExtractInt(e, 'to_port') BETWEEN -2147483648 AND 2147483647))
				AND (JSONType(e, 'cidrs') = 'Null' OR (JSONType(e, 'cidrs') = 'Array' AND arrayAll(c -> JSONType(c) IN ('Null', 'String'), JSONExtractArrayRaw(e, 'cidrs')))),
			JSONExtractArrayRaw(kv.2))))`

// inventoryProviders is every provider with a live inventory row, under the
// Assets page's definition (asset.InventoryReadCond, which also keeps IaC
// declared_* rows from counting as a cloud's inventory). It asks only
// whether a row exists, never how many, so it reads the unmerged table
// without FINAL or a per-id argMax: an older version of an asset passes the
// liveness gate only when its newest does (last_seen only grows), so the one
// way it names an extra provider is an asset whose provider or type changed
// between versions, which then has inventory under both. A full-table read of
// three narrow columns.
//
// Not a const: it concatenates asset.InventoryReadCond, a package-level var.
var inventoryProviders = `SELECT provider FROM assets WHERE ` + asset.InventoryReadCond + ` GROUP BY provider`

// maxSampleIDs bounds the asset IDs one sample names (maxSampleIDsSQL is the
// same number as SQL text).
const (
	maxSampleIDs    = 10
	maxSampleIDsSQL = "10"
)

// inventoryTimeout bounds the sample read; it scans the gated assets table.
const inventoryTimeout = 30 * time.Second

// Providers implements Inventory.
func (r *CHInventory) Providers(ctx context.Context) ([]string, error) {
	qCtx, cancel := context.WithTimeout(ctx, inventoryTimeout)
	defer cancel()
	var out []string
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var p string
			if err := rows.Scan(&p); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			out = append(out, p)
		}
		return rows.Err()
	}, inventoryProviders)
	if err != nil {
		return nil, fmt.Errorf("Providers: %w", err)
	}
	return out, nil
}

// CHInventory reads inventory samples from ClickHouse.
type CHInventory struct{ ch *db.CH }

// NewCHInventory wires the inventory reader.
func NewCHInventory(ch *db.CH) *CHInventory { return &CHInventory{ch: ch} }

// Samples implements Inventory. spec.Keys must be non-empty: with no evidence
// keys nothing is known to make an asset evaluable.
func (r *CHInventory) Samples(ctx context.Context, spec EvidenceSpec) ([]Sample, error) {
	if len(spec.Types) == 0 {
		return nil, nil
	}
	if len(spec.Keys) == 0 {
		return nil, errors.New("Samples: no evidence keys")
	}
	qCtx, cancel := context.WithTimeout(ctx, inventoryTimeout)
	defer cancel()
	typePH, typeArgs := dbutil.CHIn(spec.Types)
	keyPH, keyArgs := dbutil.CHIn(spec.Keys)
	probeProviders := make([]string, len(spec.Probes))
	probeTypes := make([]string, len(spec.Probes))
	probeKeys := make([][]string, len(spec.Probes))
	for i, p := range spec.Probes {
		probeProviders[i], probeTypes[i], probeKeys[i] = p.Provider, p.Type, p.Keys
	}
	valueKeys := append([]string{}, spec.ValueKeys...) // never nil: binds as []
	exclRegions, exclIDs := [][]string{}, []string{}   // never nil: binds as []
	for _, e := range spec.Excluded {
		exclRegions, exclIDs = append(exclRegions, append([]string{}, e.Regions...)), append(exclIDs, e.ConnectorID)
	}
	args := []any{valueKeys, probeProviders, probeTypes, probeKeys, exclRegions, exclIDs}
	args = append(append(append(args, keyArgs...), typeArgs...), typeArgs...)
	sweepIDs, sweepCutoffs, sweepUnread := []string{}, []int64{}, [][]string{} // never nil: binds as []
	for _, sw := range spec.Sweeps {
		sweepIDs, sweepCutoffs = append(sweepIDs, sw.ConnectorID), append(sweepCutoffs, sw.Before.Unix())
		sweepUnread = append(sweepUnread, append([]string{}, sw.Unread...))
	}
	args = append(args, sweepIDs, sweepCutoffs, sweepUnread)
	var out []Sample
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var provider, typ, region string
			var ks, vs, ids []string
			var members uint64 // count() is UInt64; downcast explicitly (CLAUDE.md)
			var unread uint8
			if err := rows.Scan(&provider, &typ, &ks, &vs, &members, &ids, &unread, &region); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			if len(ks) != len(vs) {
				return fmt.Errorf("scan (%s/%s): %d evidence keys, %d values", provider, typ, len(ks), len(vs))
			}
			a := asset.Asset{Provider: asset.Provider(provider), Type: typ, Region: region, Metadata: make(map[string]string, len(ks))}
			for i, k := range ks {
				a.Metadata[k] = vs[i]
			}
			out = append(out, Sample{Asset: a, Members: int(members), MemberIDs: ids, Unread: unread != 0})
		}
		return rows.Err()
	}, fmt.Sprintf(inventorySamples, typePH, keyPH), args...)
	if err != nil {
		return nil, fmt.Errorf("Samples: %w", err)
	}
	return out, nil
}
