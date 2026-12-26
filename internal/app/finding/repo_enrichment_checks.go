package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// Raw immutable keys own progress. Repeated findings reads share a snapshot;
// Map decoding retains the ordinary reader's duplicate-key behavior.
const enrichmentCheckPageQuery = `WITH page AS (
 SELECT id FROM findings WHERE source=? AND id>? AND id<=?
 GROUP BY source,id ORDER BY source,id LIMIT ?)
 SELECT f.id,argMax(f.source,f.synced_at),argMax(f.type,f.synced_at),
 argMax(f.severity,f.synced_at),argMax(f.resource_id,f.synced_at),
 argMax(f.check_id,f.synced_at),argMax(f.resolved_at,f.synced_at),
 fe.score,fe.known_exploited,argMax(mapFilter((k,v)->has(?,k),f.tags),f.synced_at),
 coalesce(fe.enr_at,toDateTime64(0,3)),
 if(arrayExists(p->startsWith(fe.reason,p),CAST(? AS Array(String))),fe.reason,'') FROM findings f
 LEFT JOIN (SELECT id,max(enriched_at) AS enr_at,
 argMax(score,enriched_at) AS score,argMax(known_exploited,enriched_at) AS known_exploited,
 argMax(must_fix_reason,enriched_at) AS reason
 FROM finding_enrichment WHERE id IN (SELECT id FROM page) GROUP BY id) fe ON fe.id=f.id
 WHERE f.source=? AND f.id IN (SELECT id FROM page)
 GROUP BY f.id,fe.score,fe.known_exploited,fe.enr_at,fe.reason ORDER BY f.id`

// nonNilStrings binds a nil list as an empty array, never NULL.
func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// EnrichmentCheckPage combines drift enumeration with its narrow input read.
// Raw keys advance even for resolved/current findings. Byte caps bound modeled
// retained data, not driver buffers or hard heap. A clipped page drains the
// query and resumes after its retained prefix; an oversized row fails explicitly.
func (r *CHRepo) EnrichmentCheckPage(ctx context.Context, scope SweepRange, after string, limit int, before time.Time, metadataKeys, reasonPrefixes []string) (SweepKeyPage, []EnrichmentCheck, error) {
	if scope.Source == "" || before.IsZero() || limit < 1 || limit > 8192 || len(metadataKeys) > 16 {
		return SweepKeyPage{}, nil, fmt.Errorf("EnrichmentCheckPage: source and cutoff required, limit 1..8192, at most16 metadata keys")
	}
	before = before.Truncate(time.Millisecond)
	ctx, cancel := context.WithTimeout(ctx, batchReadTimeout)
	defer cancel()
	ctx = r.ch.WithQuerySettings(ctx, map[string]any{"enable_shared_storage_snapshot_in_query": 1, "optimize_aggregation_in_order": 1, "aggregation_in_order_max_block_bytes": 4 << 20, "max_block_size": 4096})
	var page SweepKeyPage
	var checks []EnrichmentCheck
	raw, idsBytes, projectionBytes := 0, 0, 0
	clipped := false
	epoch := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var row EnrichmentCheck
			var severity string
			var known uint8
			var enriched time.Time
			if err := rows.Scan(&row.ID, &row.Source, &row.Type, &severity, &row.ResourceID, &row.CheckID, &row.ResolvedAt, &row.Score, &known, &row.Metadata, &enriched, &row.MustFixReason); err != nil {
				return err
			}
			raw++
			if raw > limit {
				return fmt.Errorf("raw row bound exceeded")
			}
			if clipped {
				continue
			}
			row.Severity, row.KnownExploited = Severity(severity), known != 0
			charge := 256 + len(row.ID) + len(row.Source) + len(row.Type) + len(row.ResourceID) + len(row.CheckID) + len(severity) + len(row.MustFixReason)
			for k, v := range row.Metadata {
				charge += 64 + len(k) + len(v)
			}
			if len(row.ID) > 1<<20 || charge > 4<<20 {
				return fmt.Errorf("single projected row exceeds logical byte bound")
			}
			if idsBytes+len(row.ID) > 1<<20 || projectionBytes+charge > 4<<20 {
				clipped = true
				continue
			}
			idsBytes += len(row.ID)
			projectionBytes += charge
			page.IDs = append(page.IDs, row.ID)
			page.AfterID = row.ID
			if row.ResolvedAt.Before(epoch) && !enriched.Before(epoch) {
				if enriched.After(before) {
					page.EnrichedAfterCutoff = true
				} else {
					checks = append(checks, row)
				}
			}
		}
		return rows.Err()
	}, enrichmentCheckPageQuery, scope.Source, after, scope.ThroughID, limit, metadataKeys, nonNilStrings(reasonPrefixes), scope.Source)
	if err != nil {
		return SweepKeyPage{}, nil, fmt.Errorf("EnrichmentCheckPage: %w", err)
	}
	page.Done = !clipped && raw < limit
	return page, checks, nil
}
