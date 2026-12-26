package asset

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// How long a commit check stands before the image is checked again. A match
// is a fact about an immutable commit, re-read only so the row outlives the
// table's TTL; a miss may turn into a match once the repository's default
// branch, or the installation, changes.
const (
	imageCommitMatchRecheck = 90 * 24 * time.Hour
	imageCommitMissRecheck  = 14 * 24 * time.Hour
	// imageCommitUndatedRecheck is the re-check of a miss on an image whose
	// push time is unknown: its commit may simply not have been indexed yet.
	imageCommitUndatedRecheck = 24 * time.Hour
	// imageCommitRotation is how often the candidate order is reshuffled, so
	// a backlog larger than a sweep's budget cannot starve any image.
	imageCommitRotation = time.Hour
)

// commitTagRE is the ClickHouse spelling of CommitPrefix's pattern, on the
// whole image name (the tag follows its last ':'); the Go check still runs on
// every row read. [.] rather than an escaped dot: a ClickHouse string literal
// reads its own escapes.
const commitTagRE = `:(?:(?:v?[0-9]+(?:[.][0-9]+)+(?:[-+.][0-9A-Za-z]+)*|[A-Za-z][0-9A-Za-z._-]*)[-_+.])?(?:sha-|g)?([0-9a-f]{7,40})$`

// leadingCommitTagRE is the ClickHouse spelling of leadingCommitRE, on the
// whole image name.
const leadingCommitTagRE = `:([0-9a-f]{40})[-_.][0-9A-Za-z._-]+$`

// currentImageCommitChecks selects the images one connector (the ? argument)
// holds a current commit check of: a match within imageCommitMatchRecheck, a
// miss within imageCommitMissRecheck (imageCommitUndatedRecheck when the push
// time is unknown).
var currentImageCommitChecks = `
		SELECT JSONExtractString(argMax(metadata, synced_at), 'target_id') FROM assets
		WHERE type = '` + TypeDeclaredImageCommit + `' AND JSONExtractString(metadata, '` + MetaImageCommitConnector + `') = ?
		GROUP BY id
		HAVING max(last_seen) > now() - toIntervalSecond(
			multiIf(JSONExtractString(argMax(metadata, synced_at), '` + MetaImageCommitVerdict + `') = '` + ImageCommitMatch + `', ` +
	strconv.Itoa(int(imageCommitMatchRecheck.Seconds())) + `,
				JSONExtractString(argMax(metadata, synced_at), '` + MetaPushedAt + `') = '', ` +
	strconv.Itoa(int(imageCommitUndatedRecheck.Seconds())) + `, ` + strconv.Itoa(int(imageCommitMissRecheck.Seconds())) + `))`

// selectImageTagCandidates picks live container images whose tag is
// commit-shaped and that hold no current commit check by one connector, in an
// order that changes every imageCommitRotation. It aggregates only the images
// some row of which named such a tag (that id filter runs before the
// aggregation), over all of their rows, so an image whose newest name dropped
// the tag is not picked by an older one; LIMIT bounds the result.
var selectImageTagCandidates = `SELECT id, latest_name, pushed FROM (
	SELECT id, argMax(name, synced_at) AS latest_name,
		argMaxIf(JSONExtractString(metadata, '` + MetaPushedAt + `'), synced_at,
			JSONExtractString(metadata, '` + MetaPushedAt + `') != '') AS pushed
	FROM assets
	WHERE type = 'container_image' AND ` + inventoryReadCond + ` AND id IN (
		SELECT id FROM assets WHERE type = 'container_image'
			AND (match(name, '` + commitTagRE + `') OR match(name, '` + leadingCommitTagRE + `')))
	GROUP BY id
) WHERE (match(extract(latest_name, '` + commitTagRE + `'), '[a-f]')
		OR match(extract(latest_name, '` + leadingCommitTagRE + `'), '[a-f]'))
	AND id NOT IN (` + currentImageCommitChecks + `)
ORDER BY sipHash64(id, intDiv(toUnixTimestamp(now()), ` + strconv.Itoa(int(imageCommitRotation.Seconds())) + `))
LIMIT ?`

// selectImageCommitChecks reads every connector's current commit check of the
// given images. The checks are one row per connector and image, a small type.
const selectImageCommitChecks = `SELECT id, argMax(metadata, synced_at) FROM assets
	WHERE type = '` + TypeDeclaredImageCommit + `' AND JSONExtractString(metadata, 'target_id') IN (%s)
	GROUP BY id`

// repoImageCoverageCounts counts the repositories of each owner's latest
// listing, per GitHub connector, by the declared_image_build_coverage their
// newest row carries: how many had their files read for the image paths they
// name. Same listing and freshness window as repoSBOMCoverageCounts.
var repoImageCoverageCounts = `SELECT connector, if(seen > now() - INTERVAL ` + strconv.Itoa(int(graphschema.EdgeFreshnessWindow.Seconds())) + ` SECOND, cov, '') AS bucket, uniqExact(id) FROM (
	SELECT id, connector, cov, seen, max(seen) OVER (PARTITION BY splitByChar('/', id)[1]) AS owner_seen FROM (
		SELECT id, argMax(JSONExtractString(metadata, '` + MetaImageBuildCoverage + `'), synced_at) AS cov,
			argMax(JSONExtractString(metadata, 'prov_connector_id'), synced_at) AS connector, max(last_seen) AS seen
		FROM assets
		WHERE type = 'github_repo' AND ` + inventoryReadCond + `
		GROUP BY id
	)
) WHERE seen > owner_seen - INTERVAL ` + strconv.Itoa(int(repoListingWindow.Seconds())) + ` SECOND
GROUP BY connector, bucket`

// ImageTagCandidates returns up to limit images whose commit-shaped tag, or
// failing that whose OCI revision annotation, has no current commit check by
// connectorID.
func (r *CHRepo) ImageTagCandidates(ctx context.Context, connectorID string, limit int) ([]ImageTagCandidate, error) {
	if limit < 1 || limit > 1000 || connectorID == "" {
		return nil, fmt.Errorf("ImageTagCandidates: invalid read bounds")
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
	}, selectImageTagCandidates, connectorID, limit)
	if err != nil {
		return nil, fmt.Errorf("ImageTagCandidates: %w", err)
	}
	// What is left of the budget goes to images whose own OCI annotations name
	// their commit: a plain version tag ("2.0.0") names none.
	if len(out) < limit {
		seen := make(map[string]bool, len(out))
		for _, c := range out {
			seen[c.ImageID] = true
		}
		more, err := r.imageRevisionCandidates(ctx, connectorID, limit-len(out), seen)
		if err != nil {
			return nil, fmt.Errorf("ImageTagCandidates: %w", err)
		}
		out = append(out, more...)
	}
	return out, nil
}

// ImageCommitChecks returns every connector's commit check of the images.
func (r *CHRepo) ImageCommitChecks(ctx context.Context, imageIDs []string) ([]Asset, error) {
	if len(imageIDs) == 0 {
		return nil, nil
	}
	if len(imageIDs) > MaxLocationImages {
		return nil, fmt.Errorf("ImageCommitChecks: %d images exceed the read bound", len(imageIDs))
	}
	ctx, cancel := r.lineageContext(ctx)
	defer cancel()
	in, args := dbutil.CHIn(imageIDs)
	var out []Asset
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id, raw string
			if err := rows.Scan(&id, &raw); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			a := Asset{ID: id, Type: TypeDeclaredImageCommit, Metadata: map[string]string{}}
			if err := json.Unmarshal([]byte(raw), &a.Metadata); err != nil {
				return fmt.Errorf("decode %s: %w", id, err)
			}
			out = append(out, a)
		}
		return rows.Err()
	}, fmt.Sprintf(selectImageCommitChecks, in), args...)
	if err != nil {
		return nil, fmt.Errorf("ImageCommitChecks: %w", err)
	}
	return out, nil
}

// RepoImageCoverage counts, per GitHub connector, the repositories whose files
// were read for the image paths they name.
func (r *CHRepo) RepoImageCoverage(ctx context.Context) (map[string]RepoImageCoverage, error) {
	ctx, cancel := r.lineageContext(ctx)
	defer cancel()
	out := map[string]RepoImageCoverage{}
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var connector, coverage string
			var n uint64
			if err := rows.Scan(&connector, &coverage, &n); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			c := out[connector]
			c.add(coverage, n)
			out[connector] = c
		}
		return rows.Err()
	}, repoImageCoverageCounts)
	if err != nil {
		return nil, fmt.Errorf("RepoImageCoverage: %w", err)
	}
	return out, nil
}
