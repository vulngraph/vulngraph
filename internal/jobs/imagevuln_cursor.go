package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// pgImageScanCursor is the Postgres-backed cursor (image_scan_state), mirroring
// osv_scanned_packages.
type pgImageScanCursor struct{ pool *pgxpool.Pool }

func newImageScanCursor(pool *pgxpool.Pool) ImageScanCursor {
	if pool == nil {
		return nil
	}
	return pgImageScanCursor{pool: pool}
}

// selectImageScanState reads the whole cursor — one row per digest ever tried,
// which is bounded by the container_image inventory (typically hundreds).
const selectImageScanState = `
SELECT digest, scanned_at, attempted_at, failures, last_error
FROM image_scan_state`

// markImagesScanned records a completed scan attempt and clears the failure
// state. Package coverage is tracked separately by the image's findings.
const markImagesScanned = `
INSERT INTO image_scan_state (digest, scanned_at, attempted_at, failures, last_error)
SELECT unnest($1::text[]), now(), now(), 0, ''
ON CONFLICT (digest) DO UPDATE
    SET scanned_at = now(), attempted_at = now(), failures = 0, last_error = ''`

// markImagesFailed records the attempt WITHOUT touching scanned_at: the digest
// stops sorting ahead of healthy images, but it is still not counted as scanned.
const markImagesFailed = `
INSERT INTO image_scan_state (digest, attempted_at, failures, last_error)
SELECT d, now(), 1, e FROM unnest($1::text[], $2::text[]) AS t(d, e)
ON CONFLICT (digest) DO UPDATE
    SET attempted_at = now(),
        failures     = image_scan_state.failures + 1,
        last_error   = excluded.last_error`

// pruneOrphanedImageScans deletes image_scan_state rows whose digest is no
// longer present in the current container_image inventory (a rebuild that
// retagged the image to a new digest, or the asset decommissioned outright),
// scoped to rows already past the rescan cutoff. Mirrors OSV's
// DeleteOrphanedScannedPackages: without this, such a row is never re-attempted
// and never ages out, permanently depressing the oldest-scanned coverage gauge
// even though live coverage is healthy. `scanned_at IS NOT NULL` leaves a digest
// that has NEVER scanned cleanly untouched — that is
// graph_image_scan_never_scanned's own accepted floor, not this metric's problem.
const pruneOrphanedImageScans = `
DELETE FROM image_scan_state
WHERE scanned_at IS NOT NULL
  AND scanned_at < $1
  AND NOT (digest = ANY($2::text[]))`

// ImageScanCoverage is the image-vuln sweep's actual coverage of the estate, read
// from its own cursor. graph_job_runs_total{worker="refresh_image_vuln"} only
// answers "did the job run", which is a different question in both directions —
// a truncated-but-productive sweep can look failed, and a sweep that scans
// nothing can look fine. Only the cursor knows how much is actually covered.
type ImageScanCoverage struct {
	TrackedDigests int64     // digests the sweep has ever attempted
	NeverScanned   int64     // attempted but never completed a scan (e.g. pull denied)
	CoveredRecent  int64     // scanned inside the freshness window — 0 means the sweep is dark
	OldestScanned  time.Time // worst-covered digest; zero when nothing has ever been scanned
}

// selectImageScanCoverage aggregates the cursor table (one row per digest). $1 is the
// freshness cutoff, passed in from Go so the window cannot drift from
// imageRescanAfter.
const selectImageScanCoverage = `
SELECT count(*)                                        AS tracked,
       count(*) FILTER (WHERE scanned_at IS NULL)      AS never_scanned,
       count(*) FILTER (WHERE scanned_at >= $1)        AS covered_recent,
       min(scanned_at)                                 AS oldest_scanned
FROM image_scan_state`

// ReadImageScanCoverage reads the image-vuln coverage gauges' Postgres source.
//
// Mirrors OSVScanStaleness' posture: log and return the error rather than
// panicking a scrape, letting the caller (cmd/graph/worker_metrics.go) emit
// nothing this scrape. The freshness cutoff is imageRescanAfter plus one sweep
// interval of grace, so a digest is only "not covered recently" once the sweep
// has actually had a tick in which to get to it.
func ReadImageScanCoverage(ctx context.Context, pool *pgxpool.Pool) (ImageScanCoverage, error) {
	queryCtx, cancel := context.WithTimeout(ctx, cursorTimeout)
	defer cancel()

	cutoff := time.Now().Add(-(imageRescanAfter + imageVulnInterval))
	var (
		out    ImageScanCoverage
		oldest *time.Time
	)
	err := pool.QueryRow(queryCtx, selectImageScanCoverage, cutoff).
		Scan(&out.TrackedDigests, &out.NeverScanned, &out.CoveredRecent, &oldest)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).
			Msg("ImageScanCoverage: query failed — image-scan coverage metrics skipped this scrape")
		return ImageScanCoverage{}, fmt.Errorf("ImageScanCoverage: %w", err)
	}
	if oldest != nil {
		out.OldestScanned = *oldest
	}
	return out, nil
}

// cursorTimeout bounds each cursor statement. The sweep may be at its own
// deadline when it writes, and a hung cursor write must not become the reason
// the whole pass is lost.
const cursorTimeout = 30 * time.Second

func (c pgImageScanCursor) States(ctx context.Context) (map[string]imageScanState, error) {
	queryCtx, cancel := context.WithTimeout(ctx, cursorTimeout)
	defer cancel()

	rows, err := c.pool.Query(queryCtx, selectImageScanState)
	if err != nil {
		return nil, fmt.Errorf("States: %w", err)
	}
	defer rows.Close()

	out := map[string]imageScanState{}
	for rows.Next() {
		var (
			digest      string
			scannedAt   *time.Time
			attemptedAt *time.Time
			failures    int32
			lastError   string
		)
		if err := rows.Scan(&digest, &scannedAt, &attemptedAt, &failures, &lastError); err != nil {
			return nil, fmt.Errorf("States: scan: %w", err)
		}
		state := imageScanState{failures: int(failures), lastError: lastError}
		if scannedAt != nil {
			state.scannedAt = *scannedAt
		}
		if attemptedAt != nil {
			state.attemptedAt = *attemptedAt
		}
		out[digest] = state
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("States: rows: %w", err)
	}
	return out, nil
}

func (c pgImageScanCursor) MarkScanned(ctx context.Context, digests []string) error {
	execCtx, cancel := context.WithTimeout(ctx, cursorTimeout)
	defer cancel()
	if _, err := c.pool.Exec(execCtx, markImagesScanned, digests); err != nil {
		return fmt.Errorf("MarkScanned: %w", err)
	}
	return nil
}

func (c pgImageScanCursor) MarkFailed(ctx context.Context, failures []imageFailure) error {
	digests := make([]string, 0, len(failures))
	reasons := make([]string, 0, len(failures))
	for _, f := range failures {
		digests = append(digests, f.digest)
		reasons = append(reasons, f.reason)
	}
	execCtx, cancel := context.WithTimeout(ctx, cursorTimeout)
	defer cancel()
	if _, err := c.pool.Exec(execCtx, markImagesFailed, digests, reasons); err != nil {
		return fmt.Errorf("MarkFailed: %w", err)
	}
	return nil
}

func (c pgImageScanCursor) PruneOrphaned(ctx context.Context, liveDigests []string, cutoff time.Time) (int64, error) {
	execCtx, cancel := context.WithTimeout(ctx, cursorTimeout)
	defer cancel()
	tag, err := c.pool.Exec(execCtx, pruneOrphanedImageScans, cutoff, liveDigests)
	if err != nil {
		return 0, fmt.Errorf("PruneOrphaned: %w", err)
	}
	return tag.RowsAffected(), nil
}
