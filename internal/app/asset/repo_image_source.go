package asset

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// selectImageSources reads the OCI source rows of the given images, by row id
// (ImageSourceID), collapsed with argMax: one row per image, a small type.
const selectImageSources = `SELECT JSONExtractString(argMax(metadata, synced_at), 'target_id'), argMax(metadata, synced_at) FROM assets
	WHERE type = '` + TypeDeclaredImageSource + `' AND id IN (%s)
	GROUP BY id`

// selectScannedImages names the given images a scan recorded a base identity
// for: every completed scan records one, so an image without a row has not
// been scanned (inside the table's TTL) and its labels were never read.
const selectScannedImages = `SELECT DISTINCT image_id FROM image_bases WHERE image_id IN (%s)`

// ImageSourceReads returns the OCI source rows of the images, keyed by image
// id, and which of the images a scan has read at all.
func (r *CHRepo) ImageSourceReads(ctx context.Context, imageIDs []string) (map[string]Asset, map[string]bool, error) {
	if len(imageIDs) == 0 {
		return nil, nil, nil
	}
	if len(imageIDs) > MaxLocationImages {
		return nil, nil, fmt.Errorf("ImageSourceReads: %d images exceed the read bound", len(imageIDs))
	}
	ctx, cancel := r.lineageContext(ctx)
	defer cancel()
	rowIDs := make([]string, len(imageIDs))
	for i, id := range imageIDs {
		rowIDs[i] = ImageSourceID(id)
	}
	sources := map[string]Asset{}
	in, args := dbutil.CHIn(rowIDs)
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var imageID, raw string
			if err := rows.Scan(&imageID, &raw); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			a := Asset{ID: ImageSourceID(imageID), Type: TypeDeclaredImageSource, Metadata: map[string]string{}}
			if err := json.Unmarshal([]byte(raw), &a.Metadata); err != nil {
				return fmt.Errorf("decode %s: %w", a.ID, err)
			}
			sources[imageID] = a
		}
		return rows.Err()
	}, fmt.Sprintf(selectImageSources, in), args...)
	if err != nil {
		return nil, nil, fmt.Errorf("ImageSourceReads: sources: %w", err)
	}
	scanned := map[string]bool{}
	in, args = dbutil.CHIn(imageIDs)
	err = r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			scanned[id] = true
		}
		return rows.Err()
	}, fmt.Sprintf(selectScannedImages, in), args...)
	if err != nil {
		return nil, nil, fmt.Errorf("ImageSourceReads: scanned: %w", err)
	}
	return sources, scanned, nil
}
