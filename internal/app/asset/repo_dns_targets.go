package asset

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// dnsTargetChunk bounds the values one holder read binds, so a connector with
// thousands of records sends several small queries rather than one large one.
const dnsTargetChunk = 500

// dnsTargetHolders reads every inventory resource with a row that holds one of
// the looked-up values: a public IP (public_ip is comma-joined), a host name
// (domain) or, for a bucket, its id. The match picks the ids on every stored
// version (the inner key select); the aggregation then reads ALL versions of
// those ids, so an instance that has since let an address go is still
// returned, and its latest public_ip (argMax) lacks an address an older
// version carried (groupUniqArrayIf). The match must not filter the rows the
// argMax reads: a newer version without the address does not match, and
// argMax over the matched rows alone would return the released address as the
// current one. A merge that drops the old version drops that evidence too,
// and the resource then reads as never having held the address.
//
// The key select bounds the aggregation to matching resources, and argMax
// rather than FINAL (CLAUDE.md). The grouped columns are re-projected under
// their own names before inventoryReadCond, so the gate reads each resource's
// latest type and newest last_seen, and IaC declared_* rows never count as
// holders. Both %s are the type list (db.CHIn), the outer one first; the three
// value lists bind as arrays, which an empty list cannot break.
//
// Not a const: it concatenates inventoryReadCond, a package-level var.
var dnsTargetHolders = `SELECT id, type, account_id, region, connector_id, public_ip, past_ips, domain, last_seen FROM (
		SELECT id, holder_type AS type, holder_account AS account_id, holder_region AS region,
			holder_connector AS connector_id, holder_ip AS public_ip, holder_past_ips AS past_ips,
			holder_domain AS domain, seen AS last_seen
		FROM (
			SELECT id,
				argMax(type, synced_at) AS holder_type,
				argMax(account_id, synced_at) AS holder_account,
				argMax(region, synced_at) AS holder_region,
				argMax(JSONExtractString(metadata, 'prov_connector_id'), synced_at) AS holder_connector,
				argMax(public_ip, synced_at) AS holder_ip,
				groupUniqArrayIf(public_ip, public_ip != '') AS holder_past_ips,
				argMax(domain, synced_at) AS holder_domain,
				max(last_seen) AS seen
			FROM assets
			WHERE type IN (%s) AND id IN (
				SELECT id FROM assets
				WHERE type IN (%s)
				  AND (hasAny(arrayMap(x -> trimBoth(x), splitByChar(',', public_ip)), CAST(? AS Array(String)))
					OR has(CAST(? AS Array(String)), lower(trim(TRAILING '.' FROM domain)))
					OR (type = '` + DNSTargetBucketType + `' AND has(CAST(? AS Array(String)), id)))
			)
			GROUP BY id
		)
	)
	WHERE ` + inventoryReadCond

// DNSTargetHolders implements Repo. Each value list is read in chunks of
// dnsTargetChunk; any chunk failing fails the call, so a caller never mistakes
// half an answer for the whole one.
func (r *CHRepo) DNSTargetHolders(ctx context.Context, q DNSTargetQuery) ([]DNSTargetHolder, error) {
	types := slices.Concat(DNSTargetIPTypes, DNSTargetDomainTypes, []string{DNSTargetBucketType})
	placeholders, typeArgs := dbutil.CHIn(types)
	query := fmt.Sprintf(dnsTargetHolders, placeholders, placeholders)
	seen := map[string]bool{}
	var out []DNSTargetHolder
	read := func(ips, domains, buckets []string) error {
		qCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		args := slices.Concat(typeArgs, typeArgs, []any{nonNil(ips), nonNil(domains), nonNil(buckets)})
		return r.ch.Select(qCtx, func(rows driver.Rows) error {
			for rows.Next() {
				var h DNSTargetHolder
				if err := rows.Scan(&h.ID, &h.Type, &h.AccountID, &h.Region, &h.ConnectorID, &h.PublicIP, &h.PastPublicIPs, &h.Domain, &h.LastSeen); err != nil {
					return fmt.Errorf("scan: %w", err)
				}
				if !seen[h.ID] {
					seen[h.ID] = true
					out = append(out, h)
				}
			}
			return rows.Err()
		}, query, args...)
	}
	for chunk := range slices.Chunk(q.IPs, dnsTargetChunk) {
		if err := read(chunk, nil, nil); err != nil {
			return nil, fmt.Errorf("DNSTargetHolders: ips: %w", err)
		}
	}
	for chunk := range slices.Chunk(q.Domains, dnsTargetChunk) {
		if err := read(nil, chunk, nil); err != nil {
			return nil, fmt.Errorf("DNSTargetHolders: domains: %w", err)
		}
	}
	for chunk := range slices.Chunk(q.Buckets, dnsTargetChunk) {
		if err := read(nil, nil, chunk); err != nil {
			return nil, fmt.Errorf("DNSTargetHolders: buckets: %w", err)
		}
	}
	return out, nil
}

// nonNil binds an absent list as an empty array rather than NULL.
func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
