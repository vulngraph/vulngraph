package asset

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// idleRows is the shared inner read of the idle queries: the current row of
// every EBS volume and Elastic IP, with only the columns the filter, the price
// and the ordering need. `type` is the table's leading sort key, so the WHERE
// reads only the two types' parts. inventoryReadCond is applied on the raw
// rows, where `type` and `last_seen` are the table's own columns; the
// projection uses non-shadowing aliases.
var idleRows = `
	SELECT id,
		argMax(type, synced_at)                                                AS asset_type,
		argMax(region, synced_at)                                              AS region,
		argMax(account_id, synced_at)                                          AS account_id,
		argMax(JSONExtractString(metadata, 'state'), synced_at)                AS vol_state,
		argMax(JSONExtractString(metadata, 'size_gb'), synced_at)              AS size_gb,
		argMax(JSONExtractString(metadata, 'volume_type'), synced_at)          AS volume_type,
		argMax(JSONExtractString(metadata, 'association_id'), synced_at)       AS assoc,
		argMax(JSONExtractString(metadata, 'network_interface_id'), synced_at) AS eni,
		max(last_seen)                                                         AS last_seen_at
	FROM assets
	WHERE type IN ('ebs_volume', 'elastic_ip') AND ` + inventoryReadCond + `
	GROUP BY id`

const idleShape = `((asset_type = 'ebs_volume' AND vol_state = 'available')
   OR (asset_type = 'elastic_ip' AND assoc = '' AND eni = ''))`

// idleCandidates selects the idle resources seen within the freshness window,
// largest volumes first and then the addresses, so the LIMIT keeps the
// biggest savings rather than the lowest ids.
var idleCandidates = `
SELECT id, asset_type, region, account_id, size_gb, volume_type, last_seen_at
FROM (` + idleRows + `)
WHERE ` + idleShape + ` AND last_seen_at >= now() - INTERVAL ? SECOND
ORDER BY asset_type = 'ebs_volume' DESC, toUInt32OrZero(size_gb) DESC, id
LIMIT ?`

// idleStaleCount counts the idle resources last seen before the freshness
// window: they may already be gone, so they are counted, never priced.
var idleStaleCount = `
SELECT count()
FROM (` + idleRows + `)
WHERE ` + idleShape + ` AND last_seen_at < now() - INTERVAL ? SECOND`

// IdleCandidates returns up to limit idle resources seen within fresh,
// largest first.
func (r *CHRepo) IdleCandidates(ctx context.Context, fresh time.Duration, limit int) ([]IdleResource, error) {
	qCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	var out []IdleResource
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				res      IdleResource
				size     string
				lastSeen time.Time
			)
			if err := rows.Scan(&res.ID, &res.Type, &res.Region, &res.AccountID,
				&size, &res.VolumeType, &lastSeen); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			res.LastSeen = lastSeen
			res.Reason = idleReason(res.Type)
			res.SizeGB, res.SizeKnown = parseSizeGB(size)
			out = append(out, res)
		}
		return nil
	}, idleCandidates, int64(fresh.Seconds()), limit)
	if err != nil {
		return nil, fmt.Errorf("IdleCandidates: %w", err)
	}
	return out, nil
}

// IdleStale counts idle resources last seen before fresh.
func (r *CHRepo) IdleStale(ctx context.Context, fresh time.Duration) (int, error) {
	qCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	var n uint64 // count() is UInt64; downcast explicitly (CLAUDE.md)
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			if err := rows.Scan(&n); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
		}
		return nil
	}, idleStaleCount, int64(fresh.Seconds()))
	if err != nil {
		return 0, fmt.Errorf("IdleStale: %w", err)
	}
	return int(n), nil
}

func idleReason(assetType string) string {
	if assetType == "ebs_volume" {
		return IdleUnattachedVolume
	}
	return IdleUnassociatedIP
}

// parseSizeGB reads a collector's size_gb. Zero, negative or unparsable is
// unknown: a 0 GB volume does not exist, so 0 can only mean "not reported".
func parseSizeGB(v string) (int, bool) {
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}
