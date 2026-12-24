package asset

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// How long a commit check stands before the image is checked again. A match
// is a fact about an immutable commit, re-read only so the row outlives the
// table's TTL; a miss may turn into a match once the repository's default
// branch, or the installation, changes.
const (
	imageCommitMatchRecheck = 90 * 24 * time.Hour
	imageCommitMissRecheck  = 14 * 24 * time.Hour
)

// selectImageTagCandidates picks live container images whose tag is
// commit-shaped (asset.CommitShapedTag) and that hold no current commit check,
// newest push first. A full read of the container_image type, bounded by
// LIMIT on the result; the checks are one row per image.
var selectImageTagCandidates = `SELECT id, name, pushed FROM (
	SELECT id, argMax(name, synced_at) AS name,
		argMax(JSONExtractString(metadata, '` + MetaPushedAt + `'), synced_at) AS pushed
	FROM assets
	WHERE type = 'container_image' AND ` + inventoryReadCond + `
	GROUP BY id
) WHERE match(extract(name, ':([0-9a-f]{7,40})$'), '[a-f]')
	AND id NOT IN (
		SELECT JSONExtractString(argMax(metadata, synced_at), 'target_id') FROM assets
		WHERE type = '` + TypeDeclaredImageCommit + `'
		GROUP BY id
		HAVING max(last_seen) > now() - toIntervalSecond(
			if(JSONExtractString(argMax(metadata, synced_at), '` + MetaImageCommitVerdict + `') = '` + ImageCommitMatch + `', ` +
	strconv.Itoa(int(imageCommitMatchRecheck.Seconds())) + `, ` + strconv.Itoa(int(imageCommitMissRecheck.Seconds())) + `))
	)
ORDER BY pushed DESC, id
LIMIT ?`

// repoImageCoverageCounts counts the repositories of each owner's latest
// listing by the declared_image_build_coverage their newest row carries: how
// many had their files read for the image paths they name. Same listing and
// freshness window as repoSBOMCoverageCounts.
var repoImageCoverageCounts = `SELECT if(seen > now() - INTERVAL ` + strconv.Itoa(int(graphschema.EdgeFreshnessWindow.Seconds())) + ` SECOND, cov, '') AS bucket, uniqExact(id) FROM (
	SELECT id, cov, seen, max(seen) OVER (PARTITION BY splitByChar('/', id)[1]) AS owner_seen FROM (
		SELECT id, argMax(JSONExtractString(metadata, '` + MetaImageBuildCoverage + `'), synced_at) AS cov, max(last_seen) AS seen
		FROM assets
		WHERE type = 'github_repo' AND ` + inventoryReadCond + `
		GROUP BY id
	)
) WHERE seen > owner_seen - INTERVAL ` + strconv.Itoa(int(repoListingWindow.Seconds())) + ` SECOND
GROUP BY bucket`

// ImageTagCandidates returns up to limit images whose commit-shaped tag has no
// current commit check.
func (r *CHRepo) ImageTagCandidates(ctx context.Context, limit int) ([]ImageTagCandidate, error) {
	if limit < 1 || limit > 1000 {
		return nil, fmt.Errorf("ImageTagCandidates: invalid limit %d", limit)
	}
	qCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var out []ImageTagCandidate
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var id, name, pushed string
			if err := rows.Scan(&id, &name, &pushed); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			path, tag := ImageTag(name)
			if !CommitShapedTag(tag) || path == "" {
				continue
			}
			c := ImageTagCandidate{ImageID: id, Path: path, Tag: tag}
			if t, err := time.Parse(time.RFC3339, pushed); err == nil {
				c.PushedAt = t
			}
			out = append(out, c)
		}
		return rows.Err()
	}, selectImageTagCandidates, limit)
	if err != nil {
		return nil, fmt.Errorf("ImageTagCandidates: %w", err)
	}
	return out, nil
}

// RepoImageCoverage counts repositories by whether their files were read for
// the image paths they name.
func (r *CHRepo) RepoImageCoverage(ctx context.Context) (RepoImageCoverage, error) {
	ctx, cancel := r.lineageContext(ctx)
	defer cancel()
	var out RepoImageCoverage
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var coverage string
			var n uint64
			if err := rows.Scan(&coverage, &n); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			out.add(coverage, n)
		}
		return rows.Err()
	}, repoImageCoverageCounts)
	if err != nil {
		return RepoImageCoverage{}, fmt.Errorf("RepoImageCoverage: %w", err)
	}
	return out, nil
}
