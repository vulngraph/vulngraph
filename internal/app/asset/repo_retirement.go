package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

const retirementLastSeen = "SELECT id, max(last_seen) FROM assets WHERE id IN (%s) GROUP BY id"
const retireAssetVersions = `DELETE FROM assets WHERE id IN (%s)
 AND if(last_seen = toStartOfSecond(last_seen), last_seen + INTERVAL 999999999 NANOSECOND, last_seen)
 < parseDateTime64BestEffort(mapFromArrays(?, ?)[id], 9)
 SETTINGS lightweight_deletes_sync = 1`
const retireEdgeVersions = `DELETE FROM graph_edges WHERE
 (src_id IN (%s) AND if(synced_at = toStartOfSecond(synced_at), synced_at + INTERVAL 999999999 NANOSECOND, synced_at)
 < parseDateTime64BestEffort(mapFromArrays(?, ?)[src_id], 9))
 OR (dst_id IN (%s) AND if(synced_at = toStartOfSecond(synced_at), synced_at + INTERVAL 999999999 NANOSECOND, synced_at)
 < parseDateTime64BestEffort(mapFromArrays(?, ?)[dst_id], 9))
 SETTINGS lightweight_deletes_sync = 1`

// retireSupersededEdgeVersions deletes the versions, older than the sweep that
// proved them superseded, of edges a complete edge set no longer holds. The
// src_id IN list prunes on the table's sort key; the pair list names the exact
// edges, so a live edge of another source in the batch is never touched.
//
// The cutoff binds as Unix nanoseconds into a DateTime64(9), the column's own
// type. A bound time.Time arrives as a whole-second DateTime, and ClickHouse
// 26.8.34's statistics part pruning (use_statistics_for_part_pruning) drops a
// part whose synced_at falls in the second before a DateTime bound from
// `synced_at < bound`, so the delete matched nothing and the superseded edge
// stayed.
const retireSupersededEdgeVersions = `DELETE FROM graph_edges WHERE src_id IN (%s) AND edge_type = ?
 AND has(arrayZip(?, ?), (src_id, dst_id)) AND synced_at < fromUnixTimestamp64Nano(toInt64(?))
 SETTINGS lightweight_deletes_sync = 1`

// maxSupersededEdges bounds one superseded-edge delete.
const maxSupersededEdges = 200

// RetireSupersededEdges deletes stored versions older than before of the given
// edges, one edge type at a time. A version written at or after before (the
// sweep that proved the edge gone) is a newer sighting and stays.
func (r *CHRepo) RetireSupersededEdges(ctx context.Context, edges []Edge, before time.Time) error {
	if len(edges) == 0 {
		return nil
	}
	if len(edges) > maxSupersededEdges {
		return fmt.Errorf("RetireSupersededEdges: batch exceeds %d edges", maxSupersededEdges)
	}
	if before.IsZero() {
		return fmt.Errorf("RetireSupersededEdges: zero cutoff")
	}
	byType := map[string][]Edge{}
	for _, e := range edges {
		if e.SrcID == "" || e.DstID == "" || e.EdgeType == "" {
			return fmt.Errorf("RetireSupersededEdges: edge without identity")
		}
		byType[e.EdgeType] = append(byType[e.EdgeType], e)
	}
	execCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	for edgeType, group := range byType {
		query, args := supersededEdgeDelete(edgeType, group, before)
		if err := r.ch.Exec(execCtx, query, args...); err != nil {
			return fmt.Errorf("RetireSupersededEdges: %s: %w", edgeType, err)
		}
	}
	return nil
}

// supersededEdgeDelete builds the delete for one edge type's superseded edges:
// the distinct sources (sort-key pruning), the edge type, the exact
// (src_id, dst_id) pairs as two parallel arrays zipped into tuples, and the
// cutoff, in that order.
func supersededEdgeDelete(edgeType string, edges []Edge, before time.Time) (string, []any) {
	srcSeen := map[string]bool{}
	var srcs []string
	pairSrc := make([]string, 0, len(edges))
	pairDst := make([]string, 0, len(edges))
	for _, e := range edges {
		if !srcSeen[e.SrcID] {
			srcSeen[e.SrcID] = true
			srcs = append(srcs, e.SrcID)
		}
		pairSrc = append(pairSrc, e.SrcID)
		pairDst = append(pairDst, e.DstID)
	}
	srcIn, args := dbutil.CHIn(srcs)
	args = append(args, edgeType, pairSrc, pairDst, before.UnixNano())
	return fmt.Sprintf(retireSupersededEdgeVersions, srcIn), args
}

// RetireAssets applies complete-enumeration proofs to every stored version,
// preserving observations at or after the proof's cutoff. A whole-second row
// may predate the precision migration: treat it as the end of that second so
// lost fractions cannot turn a resurfacing resource into a confirmed deletion.
// Apply this per row, including writes arriving after the eligibility read.
func (r *CHRepo) RetireAssets(ctx context.Context, deletions map[string]time.Time) ([]string, error) {
	if len(deletions) == 0 {
		return nil, nil
	}
	if len(deletions) > 200 {
		return nil, fmt.Errorf("RetireAssets: batch exceeds 200 assets")
	}
	ids := make([]string, 0, len(deletions))
	cutoffs := make([]string, 0, len(deletions))
	for id, at := range deletions {
		if id == "" || at.IsZero() {
			return nil, fmt.Errorf("RetireAssets: empty identity or deletion time")
		}
		ids = append(ids, id)
		cutoffs = append(cutoffs, at.UTC().Format(time.RFC3339Nano))
	}
	in, args := dbutil.CHIn(ids)
	// A stale replica that misses a fresh sighting would mark a live resource
	// eligible and the caller would resolve its findings as resource_gone.
	qctx, cancel := context.WithTimeout(dbutil.ReadOwnWrites(ctx), 30*time.Second)
	defer cancel()
	eligible := make(map[string]bool, len(ids))
	for _, id := range ids {
		eligible[id] = true
	}
	err := r.ch.Select(qctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			var lastSeen time.Time
			if err := rows.Scan(&id, &lastSeen); err != nil {
				return err
			}
			if !observedBeforeDeletion(lastSeen, deletions[id]) {
				delete(eligible, id)
			}
		}
		return rows.Err()
	}, fmt.Sprintf(retirementLastSeen, in), args...)
	if err != nil {
		return nil, fmt.Errorf("RetireAssets: observations: %w", err)
	}
	execCtx, execCancel := context.WithTimeout(ctx, 2*time.Minute)
	defer execCancel()
	assetArgs := append(args, ids, cutoffs)
	if err := r.ch.Exec(execCtx, fmt.Sprintf(retireAssetVersions, in), assetArgs...); err != nil {
		return nil, fmt.Errorf("RetireAssets: inventory: %w", err)
	}
	edgeArgs := append([]any{}, args...)
	edgeArgs = append(edgeArgs, ids, cutoffs)
	edgeArgs = append(edgeArgs, args...)
	edgeArgs = append(edgeArgs, ids, cutoffs)
	if err := r.ch.Exec(execCtx, fmt.Sprintf(retireEdgeVersions, in, in), edgeArgs...); err != nil {
		return nil, fmt.Errorf("RetireAssets: edges: %w", err)
	}
	out := make([]string, 0, len(eligible))
	for _, id := range ids {
		if eligible[id] {
			out = append(out, id)
		}
	}
	return out, nil
}
