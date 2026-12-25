package asset

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// selectImageRevisionCandidates picks live container images whose own OCI
// manifest annotations name a source repository and a commit (a
// declared_image_source row of origin annotation, the shape
// docker/metadata-action stamps on an image a workflow builds and pushes), and
// that hold no current commit check by one connector, in the same rotating
// order as selectImageTagCandidates. A config label is never used: an image
// inherits it from its base. The source rows are aggregated first, so only the
// images they name are aggregated after; LIMIT bounds the result.
var selectImageRevisionCandidates = `SELECT i.id, i.latest_name, i.pushed, s.rev, s.repo FROM (
	SELECT JSONExtractString(argMax(metadata, synced_at), 'target_id') AS target,
		JSONExtractString(argMax(metadata, synced_at), '` + MetaImageSourceCommit + `') AS rev,
		JSONExtractString(argMax(metadata, synced_at), 'repo') AS repo,
		JSONExtractString(argMax(metadata, synced_at), '` + MetaImageSourceOrigin + `') AS origin
	FROM assets
	WHERE type = '` + TypeDeclaredImageSource + `'
	GROUP BY id
	HAVING origin = '` + ImageSourceAnnotation + `' AND match(rev, '^[0-9a-f]{7,40}$') AND repo LIKE '%/%'
) AS s
INNER JOIN (
	SELECT id, argMax(name, synced_at) AS latest_name,
		argMaxIf(JSONExtractString(metadata, '` + MetaPushedAt + `'), synced_at,
			JSONExtractString(metadata, '` + MetaPushedAt + `') != '') AS pushed
	FROM assets
	WHERE type = 'container_image' AND ` + inventoryReadCond + ` AND id IN (
		SELECT JSONExtractString(metadata, 'target_id') FROM assets WHERE type = '` + TypeDeclaredImageSource + `')
	GROUP BY id
) AS i ON i.id = s.target
WHERE i.pushed != '' AND i.id NOT IN (` + currentImageCommitChecks + `)
ORDER BY sipHash64(i.id, intDiv(toUnixTimestamp(now()), ` + strconv.Itoa(int(imageCommitRotation.Seconds())) + `))
LIMIT ?`

// imageRevisionCandidates returns up to limit images whose OCI revision
// annotation has no current commit check by connectorID, skipping those in
// seen.
func (r *CHRepo) imageRevisionCandidates(ctx context.Context, connectorID string, limit int, seen map[string]bool) ([]ImageTagCandidate, error) {
	qCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var out []ImageTagCandidate
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var id, name, pushed, rev, repo string
			if err := rows.Scan(&id, &name, &pushed, &rev, &repo); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			path, tag := ImageTag(name)
			if seen[id] || path == "" {
				continue
			}
			c := ImageTagCandidate{ImageID: id, Path: path, Tag: tag, Revision: rev, SourceRepo: repo}
			if t, err := time.Parse(time.RFC3339, pushed); err == nil {
				c.PushedAt = t
			}
			out = append(out, c)
		}
		return rows.Err()
	}, selectImageRevisionCandidates, connectorID, limit)
	if err != nil {
		return nil, fmt.Errorf("imageRevisionCandidates: %w", err)
	}
	return out, nil
}
