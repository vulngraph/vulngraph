package asset

import (
	"context"
	"fmt"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/graphschema"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// imageRunners pairs each workload with the image it runs. DISTINCT LIMIT stops
// while streaming, so the read costs at most limit+1 pairs however many
// workloads run the images; the extra pair proves truncation.
const imageRunners = `SELECT DISTINCT src_id, src_type, dst_id FROM graph_edges
	WHERE dst_id IN (%s) AND edge_type = 'runs_image' AND ` + graphschema.EdgeFreshnessCond + ` LIMIT ?`

// RunnersOfImages returns the fresh runs_image edges into the images, with
// SrcID, SrcType and DstID set. truncated is true when more than limit exist.
func (r *CHRepo) RunnersOfImages(ctx context.Context, imageIDs []string, limit int) ([]Edge, bool, error) {
	if len(imageIDs) > 1000 || limit < 1 || limit > locationRunnerEdges {
		return nil, false, fmt.Errorf("RunnersOfImages: invalid read bounds")
	}
	if len(imageIDs) == 0 {
		return nil, false, nil
	}
	ctx, cancel := r.lineageContext(ctx)
	defer cancel()
	in, args := dbutil.CHIn(imageIDs)
	args = append(args, limit+1)
	var edges []Edge
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			e := Edge{EdgeType: "runs_image", DstType: "container_image"}
			if err := rows.Scan(&e.SrcID, &e.SrcType, &e.DstID); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			edges = append(edges, e)
		}
		return rows.Err()
	}, fmt.Sprintf(imageRunners, in), args...)
	if err != nil {
		return nil, false, fmt.Errorf("RunnersOfImages: %w", err)
	}
	return edges[:min(len(edges), limit)], len(edges) > limit, nil
}
