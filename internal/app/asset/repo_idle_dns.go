package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/graphschema"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// dnsPointersTo reads the fresh dns_points_to edges into a batch of
// destinations, at most the last argument per destination (LIMIT BY), so one
// address many records name cannot flood the read.
const dnsPointersTo = `SELECT src_id, src_type, dst_id, dst_type, edge_type, argMax(properties, synced_at)
	FROM graph_edges
	WHERE edge_type = 'dns_points_to' AND dst_id IN (%s) AND ` + graphschema.EdgeFreshnessCond + `
	GROUP BY src_id, src_type, dst_id, dst_type, edge_type
	ORDER BY dst_id, src_id
	LIMIT ? BY dst_id`

// DNSPointersTo returns the fresh dns_points_to edges into dstIDs, at most
// perTarget per destination, reading the ids in bounded batches.
func (r *CHRepo) DNSPointersTo(ctx context.Context, dstIDs []string, perTarget int) ([]Edge, error) {
	batches, err := dbutil.CHStringBatches(dstIDs)
	if err != nil {
		return nil, fmt.Errorf("DNSPointersTo: %w", err)
	}
	var out []Edge
	for _, batch := range batches {
		edges, err := r.dnsPointersBatch(ctx, batch, perTarget)
		if err != nil {
			return nil, fmt.Errorf("DNSPointersTo: %w", err)
		}
		out = append(out, edges...)
	}
	return out, nil
}

func (r *CHRepo) dnsPointersBatch(ctx context.Context, ids []string, perTarget int) ([]Edge, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	placeholders, args := dbutil.CHIn(ids)
	var edges []Edge
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				e        Edge
				propJSON string
			)
			if err := rows.Scan(&e.SrcID, &e.SrcType, &e.DstID, &e.DstType, &e.EdgeType, &propJSON); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			e.Properties = decodeMap(propJSON)
			edges = append(edges, e)
		}
		return rows.Err()
	}, fmt.Sprintf(dnsPointersTo, placeholders), append(args, perTarget)...)
	if err != nil {
		return nil, err
	}
	return edges, nil
}
