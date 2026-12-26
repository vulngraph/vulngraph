package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// EdgesOutTypesBatch is EdgesOut for many sources and edge types in one
// query per id batch: the same fresh, read-own-writes rows each EdgesOut call
// would return, together.
func (r *CHRepo) EdgesOutTypesBatch(ctx context.Context, srcIDs, edgeTypes []string) ([]Edge, error) {
	edges, err := r.typedEdgeBatches(ctx, srcIDs, edgeTypes, edgesOutTypesBatchQuery)
	if err != nil {
		return nil, fmt.Errorf("EdgesOutTypesBatch: %w", err)
	}
	return edges, nil
}

// EdgesIntoTypesBatch is EdgesIntoTypes for many destinations in one query
// per id batch, each destination keeping its own capped rows.
func (r *CHRepo) EdgesIntoTypesBatch(ctx context.Context, dstIDs, edgeTypes []string) ([]Edge, error) {
	edges, err := r.typedEdgeBatches(ctx, dstIDs, edgeTypes, edgesIntoTypesBatchQuery)
	if err != nil {
		return nil, fmt.Errorf("EdgesIntoTypesBatch: %w", err)
	}
	return edges, nil
}

func (r *CHRepo) typedEdgeBatches(ctx context.Context, ids, edgeTypes []string, query func(ids, types string) string) ([]Edge, error) {
	if len(ids) == 0 || len(edgeTypes) == 0 {
		return nil, nil
	}
	batches, err := dbutil.CHStringBatches(ids)
	if err != nil {
		return nil, err
	}
	typePlaceholders, typeArgs := dbutil.CHIn(edgeTypes)
	var edges []Edge
	for _, batch := range batches {
		idPlaceholders, args := dbutil.CHIn(batch)
		args = append(args, typeArgs...)
		qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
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
		}, query(idPlaceholders, typePlaceholders), args...)
		cancel()
		if err != nil {
			return nil, err
		}
	}
	return edges, nil
}
