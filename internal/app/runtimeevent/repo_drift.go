package runtimeevent

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

const driftTimeout = 10 * time.Second

const insertImageExecutables = `INSERT INTO image_executables (image_id, path_hashes, complete, reason, scanned_at)`

// selectImageExecutablesPresent returns, per image, whether its newest set is
// complete and which of the asked hashes it holds. A filtered read, so argMax
// over the image's versions, never FINAL; one argMax over the tuple, so the
// completeness and the hashes always come from the same version, even when two
// share a scanned_at. Only the intersection leaves the server.
const selectImageExecutablesPresent = `SELECT image_id, latest.1,
	arrayIntersect(latest.2, CAST(? AS Array(UInt64)))
FROM (
	SELECT image_id, argMax(tuple(complete, path_hashes), scanned_at) AS latest
	FROM image_executables
	WHERE image_id IN (%s)
	GROUP BY image_id
)`

// RecordImageExecutables stores one scanned image's executable set (the
// image-vuln sweep calls it). An incomplete set is stored too, with its
// reason: drift for that image is then known to be unknown, not unscanned.
func (r *CHRepo) RecordImageExecutables(ctx context.Context, imageID string, hashes []uint64, complete bool, reason string) error {
	return r.recordImageExecutables(ctx, imageID, hashes, complete, reason, time.Now())
}

func (r *CHRepo) recordImageExecutables(ctx context.Context, imageID string, hashes []uint64, complete bool, reason string, at time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, driftTimeout)
	defer cancel()
	var c uint8
	if complete {
		c = 1
	}
	err := r.ch.Batch(ctx, insertImageExecutables, func(b driver.Batch) error {
		return b.Append(imageID, hashes, c, reason, at.UTC())
	})
	if err != nil {
		return fmt.Errorf("RecordImageExecutables: %w", err)
	}
	return nil
}

// Present reads which of hashes each image's set holds. An image with no
// stored set is absent from the result.
func (r *CHRepo) Present(ctx context.Context, imageIDs []string, hashes []uint64) (map[string]ImageExecSet, error) {
	out := map[string]ImageExecSet{}
	if len(imageIDs) == 0 || len(hashes) == 0 {
		return out, nil
	}
	ph, args := dbutil.CHIn(imageIDs)
	ctx, cancel := context.WithTimeout(ctx, driftTimeout)
	defer cancel()
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			var complete uint8
			var found []uint64
			if err := rows.Scan(&id, &complete, &found); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			set := ImageExecSet{Complete: complete == 1, Present: make(map[uint64]bool, len(found))}
			for _, h := range found {
				set.Present[h] = true
			}
			out[id] = set
		}
		return rows.Err()
	}, fmt.Sprintf(selectImageExecutablesPresent, ph), append([]any{hashes}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("Present: %w", err)
	}
	return out, nil
}
