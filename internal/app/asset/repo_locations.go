package asset

import (
	"context"
	"fmt"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/graphschema"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// A package's runners are read by kind, so the image list is never spent on
// virtual machines. DISTINCT LIMIT stops while streaming, so each read costs at
// most limit+1 rows however many runners exist; the extra row proves truncation.
const (
	imagesOfPackage = `SELECT DISTINCT src_id FROM graph_edges
	WHERE dst_id = ? AND edge_type = 'runs_package' AND src_type = 'container_image' AND ` + graphschema.EdgeFreshnessCond + ` LIMIT ?`
	otherRunnersOfPackage = `SELECT count() FROM (SELECT DISTINCT src_id FROM graph_edges
	WHERE dst_id = ? AND edge_type = 'runs_package' AND src_type != 'container_image' AND ` + graphschema.EdgeFreshnessCond + ` LIMIT ?)`

	// imageRunners pairs each workload with the image it runs.
	imageRunners = `SELECT DISTINCT src_id, src_type, dst_id FROM graph_edges
	WHERE dst_id IN (%s) AND edge_type = 'runs_image' AND ` + graphschema.EdgeFreshnessCond + ` LIMIT ?`
)

// ImagesOfPackage returns up to limit container images with a fresh
// runs_package edge to the package; truncated is true when more exist.
func (r *CHRepo) ImagesOfPackage(ctx context.Context, packageID string, limit int) ([]string, bool, error) {
	if limit < 1 || limit > MaxLocationImages {
		return nil, false, fmt.Errorf("ImagesOfPackage: invalid read bounds")
	}
	ctx, cancel := r.lineageContext(ctx)
	defer cancel()
	var ids []string
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			ids = append(ids, id)
		}
		return rows.Err()
	}, imagesOfPackage, packageID, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("ImagesOfPackage: %w", err)
	}
	return ids[:min(len(ids), limit)], len(ids) > limit, nil
}

// OtherRunnersOfPackage counts, up to limit, the fresh runners of the package
// that are not container images. atLeast is true when the count stopped at limit.
func (r *CHRepo) OtherRunnersOfPackage(ctx context.Context, packageID string, limit int) (n int, atLeast bool, err error) {
	if limit < 1 {
		return 0, false, fmt.Errorf("OtherRunnersOfPackage: invalid read bounds")
	}
	ctx, cancel := r.lineageContext(ctx)
	defer cancel()
	var count uint64
	err = r.ch.Select(ctx, func(rows driver.Rows) error {
		if !rows.Next() {
			return fmt.Errorf("no count row")
		}
		return rows.Scan(&count)
	}, otherRunnersOfPackage, packageID, limit+1)
	if err != nil {
		return 0, false, fmt.Errorf("OtherRunnersOfPackage: %w", err)
	}
	return min(int(count), limit), int(count) > limit, nil
}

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
