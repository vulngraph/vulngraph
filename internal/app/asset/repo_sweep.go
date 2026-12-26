package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

const (
	insertSweep     = `INSERT INTO correlate_sweeps (rule,view_version)`
	assetWrittenAt  = `SELECT max(synced_at) FROM assets WHERE id = ?` + readOwnWrites
	assetsWrittenAt = `SELECT id, max(synced_at) FROM assets WHERE id IN (%s) GROUP BY id` + readOwnWrites
	assetFirstSeen  = `SELECT count(), minIf(first_discovered_at, first_discovered_at > toDateTime(0)),
 minIf(discovered_at, discovered_at > toDateTime(0)) FROM assets WHERE id = ?`
	latestSweep = `SELECT view_version, completed_at FROM correlate_sweeps WHERE rule = ?
 ORDER BY completed_at DESC LIMIT 1` + readOwnWrites
)

// RecordSweep marks that the full sweep of rule, whose inventory view was taken
// at viewVersion, completed. Only a full sweep calls it, after its edges,
// annotations and withdrawals were all written.
func (r *CHRepo) RecordSweep(ctx context.Context, rule string, viewVersion time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := r.ch.Batch(ctx, insertSweep, func(b driver.Batch) error {
		return b.Append(rule, viewVersion)
	}); err != nil {
		return fmt.Errorf("RecordSweep: %w", err)
	}
	return nil
}

// LatestSweep is the newest completed full sweep of rule. The zero Sweep means
// none is on record. The read sees the latest write even on ClickHouse Cloud.
func (r *CHRepo) LatestSweep(ctx context.Context, rule string) (Sweep, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var out Sweep
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			if err := rows.Scan(&out.ViewVersion, &out.CompletedAt); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
		}
		return rows.Err()
	}, latestSweep, rule)
	if err != nil {
		return Sweep{}, fmt.Errorf("LatestSweep: %w", err)
	}
	return out, nil
}

// exposureEdgesBatchQuery is edgesOutBatchQuery for exposed_to_internet, read
// after the writes this replica acknowledged, as the single-asset read is
// (outgoingExposureEdges): a "none" must not rest on an edge it missed.
func exposureEdgesBatchQuery(placeholders string) string {
	return edgesOutBatchQuery(placeholders) + readOwnWrites
}

// ExposureEdgesBatch is EdgesOutBatch of exposed_to_internet for many ids,
// one query per assetsWrittenAtBatch of them, seeing this replica's own writes.
func (r *CHRepo) ExposureEdgesBatch(ctx context.Context, ids []string) ([]Edge, error) {
	var edges []Edge
	for start := 0; start < len(ids); start += assetsWrittenAtBatch {
		ph, args := dbutil.CHIn(ids[start:min(start+assetsWrittenAtBatch, len(ids))])
		args = append(args, "exposed_to_internet")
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
		}, exposureEdgesBatchQuery(ph), args...)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("ExposureEdgesBatch: %w", err)
		}
	}
	return edges, nil
}

// assetsWrittenAtBatch bounds one AssetsWrittenAt and ExposureEdgesBatch IN list.
const assetsWrittenAtBatch = 500

// AssetsWrittenAt is AssetWrittenAt for many ids, one query per
// assetsWrittenAtBatch of them. An id no row has is absent.
func (r *CHRepo) AssetsWrittenAt(ctx context.Context, ids []string) (map[string]time.Time, error) {
	out := make(map[string]time.Time, len(ids))
	for start := 0; start < len(ids); start += assetsWrittenAtBatch {
		ph, args := dbutil.CHIn(ids[start:min(start+assetsWrittenAtBatch, len(ids))])
		qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := r.ch.Select(qCtx, func(rows driver.Rows) error {
			for rows.Next() {
				var (
					id      string
					written time.Time
				)
				if err := rows.Scan(&id, &written); err != nil {
					return fmt.Errorf("scan: %w", err)
				}
				if written.Unix() > 0 {
					out[id] = written
				}
			}
			return rows.Err()
		}, fmt.Sprintf(assetsWrittenAt, ph), args...)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("AssetsWrittenAt: %w", err)
		}
	}
	return out, nil
}

// AssetWrittenAt is the newest write time of the asset's rows, the writer's
// clock at insert. The zero time means no row is visible.
func (r *CHRepo) AssetWrittenAt(ctx context.Context, id string) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var written time.Time
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			if err := rows.Scan(&written); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
		}
		return rows.Err()
	}, assetWrittenAt, id)
	if err != nil {
		return time.Time{}, fmt.Errorf("AssetWrittenAt: %w", err)
	}
	if written.Unix() <= 0 {
		return time.Time{}, nil
	}
	return written, nil
}

// AssetFirstSeen is the earliest observation of the asset on record (see
// FirstSeen). The zero time means no row carries one. An id no row has is
// ErrNotFound: that is no asset, not one too new to have been correlated.
func (r *CHRepo) AssetFirstSeen(ctx context.Context, id string) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var (
		a    Asset
		rowN uint64
	)
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			if err := rows.Scan(&rowN, &a.FirstDiscoveredAt, &a.DiscoveredAt); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
		}
		return rows.Err()
	}, assetFirstSeen, id)
	if err != nil {
		return time.Time{}, fmt.Errorf("AssetFirstSeen: %w", err)
	}
	if rowN == 0 {
		return time.Time{}, fmt.Errorf("AssetFirstSeen %q: %w", id, ErrNotFound)
	}
	return FirstSeen(a), nil
}
