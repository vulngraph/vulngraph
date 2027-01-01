package jobs

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
)

type PGImageExtractCache struct{ pool *pgxpool.Pool }

type imageExtractPruner interface {
	PruneOrphaned(context.Context, []string, time.Time) (int64, error)
}

func newImageExtractPruner(pool *pgxpool.Pool) imageExtractPruner {
	cache := NewPGImageExtractCache(pool)
	if cache == nil {
		return nil
	}
	return cache
}

func NewPGImageExtractCache(pool *pgxpool.Pool) *PGImageExtractCache {
	if pool == nil {
		return nil
	}
	return &PGImageExtractCache{pool: pool}
}

func (c *PGImageExtractCache) Get(ctx context.Context, digest, fingerprint string) (imagevuln.ExtractedImage, bool, error) {
	queryCtx, cancel := context.WithTimeout(ctx, cursorTimeout)
	defer cancel()
	var data []byte
	err := c.pool.QueryRow(queryCtx, `SELECT payload_gz FROM image_extracted_inventories WHERE digest = $1 AND fingerprint = $2`, digest, fingerprint).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return imagevuln.ExtractedImage{}, false, nil
	}
	if err != nil {
		return imagevuln.ExtractedImage{}, false, fmt.Errorf("extract cache Get: %w", err)
	}
	img, err := imagevuln.UnmarshalExtracted(data)
	if err != nil {
		return imagevuln.ExtractedImage{}, false, fmt.Errorf("extract cache Get: %w", err)
	}
	return img, true, nil
}

func (c *PGImageExtractCache) Put(ctx context.Context, digest, fingerprint string, img imagevuln.ExtractedImage) error {
	data, err := imagevuln.MarshalExtracted(img)
	if err != nil {
		return fmt.Errorf("extract cache Put: %w", err)
	}
	queryCtx, cancel := context.WithTimeout(ctx, cursorTimeout)
	defer cancel()
	_, err = c.pool.Exec(queryCtx, `INSERT INTO image_extracted_inventories (digest, fingerprint, payload_gz)
VALUES ($1, $2, $3) ON CONFLICT (digest) DO UPDATE SET fingerprint = excluded.fingerprint,
payload_gz = excluded.payload_gz, extracted_at = now()`, digest, fingerprint, data)
	if err != nil {
		return fmt.Errorf("extract cache Put: %w", err)
	}
	return nil
}

func (c *PGImageExtractCache) PruneOrphaned(ctx context.Context, digests []string, cutoff time.Time) (int64, error) {
	queryCtx, cancel := context.WithTimeout(ctx, cursorTimeout)
	defer cancel()
	tag, err := c.pool.Exec(queryCtx, `DELETE FROM image_extracted_inventories WHERE extracted_at < $1 AND NOT (digest = ANY($2::text[]))`, cutoff, digests)
	if err != nil {
		return 0, fmt.Errorf("extract cache PruneOrphaned: %w", err)
	}
	return tag.RowsAffected(), nil
}
