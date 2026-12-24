package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// exposureClaimingIDs selects the assets whose fresh exposed_to_internet edges
// claim exposure: the SQL form of ExposureClaims, which keeps what
// ExposureEdgesTier does not read as none. The latest version of each edge
// counts, and it is none only when it decodes as the Go read decodes it (a flat
// object of string values, decodeMap) and its last public_access is "none".
// Anything else, an unreadable document, a non-string value or a missing grade,
// is possible, as ExposureEdgeTier reads it: the filter fails open. The list's
// internet-facing filter applies it, so the filter, the list rows and the asset
// read agree. The aggregation is over exposure edges only.
const exposureClaimingIDs = `id IN (SELECT src_id FROM (
		SELECT src_id, argMax(properties, synced_at) AS props FROM graph_edges
		WHERE edge_type = 'exposed_to_internet' AND ` + graphschema.EdgeFreshnessCond + `
		GROUP BY src_id, dst_id)
	WHERE NOT (isValidJSON(props) AND JSONType(props) = 'Object' AND JSONHas(props, 'public_access') AND
		arrayAll(kv -> JSONType(kv.2) = 'String', JSONExtractKeysAndValuesRaw(props)) AND
		JSONExtractString(arrayLast(kv -> kv.1 = 'public_access', JSONExtractKeysAndValuesRaw(props)).2) = 'none'))`

// exposureConfirmedIDs selects the assets with a confirmed claim: some fresh
// exposed_to_internet edge whose latest version decodes as the Go read
// decodes it and grades public_access "confirmed" (ExposureEdgeTier). Every
// other claim is possible, so possible-only is exposureClaimingIDs AND NOT
// this; an undecodable edge is never confirmed.
const exposureConfirmedIDs = `id IN (SELECT src_id FROM (
		SELECT src_id, argMax(properties, synced_at) AS props FROM graph_edges
		WHERE edge_type = 'exposed_to_internet' AND ` + graphschema.EdgeFreshnessCond + `
		GROUP BY src_id, dst_id)
	WHERE isValidJSON(props) AND JSONType(props) = 'Object'
		AND arrayAll(kv -> JSONType(kv.2) = 'String', JSONExtractKeysAndValuesRaw(props))
		AND JSONExtractString(arrayLast(kv -> kv.1 = 'public_access', JSONExtractKeysAndValuesRaw(props)).2) = 'confirmed')`

// staleExposureSources lists assets holding a live internet exposure edge
// version written before the cutoff.
const staleExposureSources = `SELECT DISTINCT src_id FROM graph_edges
 WHERE edge_type = 'exposed_to_internet' AND dst_id = 'internet'
 AND src_id IN (%s) AND ` + graphschema.EdgeFreshnessCond + ` AND synced_at < fromUnixTimestamp64Nano(toInt64(?))`

// retractExposureVersions removes only versions older than the cutoff: an
// exposure written during or after the withdrawing sweep is newer evidence.
const retractExposureVersions = `DELETE FROM graph_edges
 WHERE edge_type = 'exposed_to_internet' AND dst_id = 'internet'
 AND src_id IN (%s) AND synced_at < fromUnixTimestamp64Nano(toInt64(?))
 SETTINGS lightweight_deletes_sync = 1`

// StaleExposureSources returns the assets whose internet exposure edge has a
// live version older than before.
func (r *CHRepo) StaleExposureSources(ctx context.Context, before time.Time, candidates []string) ([]string, error) {
	if len(candidates) == 0 {
		return nil, nil
	}
	if len(candidates) > ExposureLookupRows {
		return nil, fmt.Errorf("StaleExposureSources: too many candidates")
	}
	bytes := 0
	for _, id := range candidates {
		bytes += len(id)
		if bytes > ExposureLookupBytes {
			return nil, fmt.Errorf("StaleExposureSources: candidate IDs exceed byte budget")
		}
	}
	in, args := dbutil.CHIn(candidates)
	qCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var ids []string
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			ids = append(ids, id)
		}
		return rows.Err()
	}, fmt.Sprintf(staleExposureSources, in), append(args, before.UnixNano())...)
	if err != nil {
		return nil, fmt.Errorf("StaleExposureSources: %w", err)
	}
	return ids, nil
}

// RetractExposure deletes the internet exposure edge versions of ids written
// before the cutoff.
func (r *CHRepo) RetractExposure(ctx context.Context, ids []string, before time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	if len(ids) > ExposureRetractionLimit {
		return fmt.Errorf("RetractExposure: batch exceeds %d assets", ExposureRetractionLimit)
	}
	in, args := dbutil.CHIn(ids)
	qCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := r.ch.Exec(qCtx, fmt.Sprintf(retractExposureVersions, in), append(args, before.UnixNano())...); err != nil {
		return fmt.Errorf("RetractExposure: %w", err)
	}
	return nil
}
