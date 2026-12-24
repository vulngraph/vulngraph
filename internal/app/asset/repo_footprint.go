package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/graphschema"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// The running sets, over fresh edges only. An image runs when a workload has
// a fresh runs_image edge to it; a package runs when an image that ships it
// runs. A package installed on a host (a VM's runs_package edge) is installed
// on a machine, but whether a process loads it is not collected, so a host
// makes it neither running nor not running.
const (
	runningImageIDs   = `SELECT dst_id FROM graph_edges WHERE edge_type = 'runs_image' AND dst_type = 'container_image' AND ` + graphschema.EdgeFreshnessCond
	imagedPackageIDs  = `SELECT dst_id FROM graph_edges WHERE edge_type = 'runs_package' AND src_type = 'container_image' AND ` + graphschema.EdgeFreshnessCond
	hostedPackageIDs  = `SELECT dst_id FROM graph_edges WHERE edge_type = 'runs_package' AND src_type != 'container_image' AND ` + graphschema.EdgeFreshnessCond
	runningPackageIDs = imagedPackageIDs + ` AND src_id IN (` + runningImageIDs + `)`
)

// runningCond is the SQL form of Footprint's running verdict (RunningVerdict),
// for packages and container images; every other type matches no state.
//
//   - yes: an image a workload runs, or a package such an image ships.
//   - no: measured only with a complete workload inventory (NoMeasurable): an
//     image no workload runs, or a package shipped only in images none of
//     which runs and installed on no host.
//   - unknown: every package and image that is neither.
func runningCond(r RunningFilter) string {
	yes := `((type = 'container_image' AND id IN (` + runningImageIDs + `)) OR (type = 'package' AND id IN (` + runningPackageIDs + `)))`
	no := `((type = 'container_image' AND id NOT IN (` + runningImageIDs + `)) OR (type = 'package' AND id IN (` + imagedPackageIDs + `) AND id NOT IN (` + runningPackageIDs + `) AND id NOT IN (` + hostedPackageIDs + `)))`
	if !r.NoMeasurable {
		no = "0"
	}
	switch r.State {
	case RunningYes:
		return yes
	case RunningNo:
		return no
	default:
		return `type IN ('package', 'container_image') AND NOT ` + yes + ` AND NOT ` + no
	}
}

// Footprint reads, batched over a page's packages and images. The DISTINCT
// and groupUniqArray bounds keep each row small however many runners exist.
const (
	// packageRunnerKinds counts each package's fresh runners by runner type,
	// with a few of each for the row's top locations. %d is the sample size,
	// %s the package ids.
	packageRunnerKinds = `SELECT dst_id, src_type, uniqExact(src_id), groupUniqArray(%d)(src_id)
	FROM graph_edges
	WHERE dst_id IN (%s) AND dst_type = 'package' AND edge_type IN ('runs_package', 'depends_on') AND ` + graphschema.EdgeFreshnessCond + `
	GROUP BY dst_id, src_type`

	// packageRunningImages counts, per package, the images shipping it that a
	// workload runs. The inner sets are limited to the page's packages' images.
	packageRunningImages = `SELECT dst_id, uniqExact(src_id)
	FROM graph_edges
	WHERE dst_id IN (%s) AND edge_type = 'runs_package' AND src_type = 'container_image' AND ` + graphschema.EdgeFreshnessCond + `
	  AND src_id IN (SELECT dst_id FROM graph_edges WHERE edge_type = 'runs_image' AND ` + graphschema.EdgeFreshnessCond + `
	    AND dst_id IN (SELECT src_id FROM graph_edges WHERE dst_id IN (%s) AND edge_type = 'runs_package' AND src_type = 'container_image' AND ` + graphschema.EdgeFreshnessCond + `))
	GROUP BY dst_id`

	// imageWorkloads counts each image's fresh running workloads, with a few.
	imageWorkloads = `SELECT dst_id, uniqExact(src_id), groupUniqArray(%d)(src_id)
	FROM graph_edges
	WHERE dst_id IN (%s) AND edge_type = 'runs_image' AND ` + graphschema.EdgeFreshnessCond + `
	GROUP BY dst_id`
)

// footprintSample is how many locations of each kind a row names.
const footprintSample = 3

// RunnerCount is how many fresh runners of one type a package has, with a
// sample of their ids.
type RunnerCount struct {
	Type   string
	Count  int
	Sample []string
}

// PackageRunnerCounts returns each package's fresh runners counted by runner
// type. A package with none is absent.
func (r *CHRepo) PackageRunnerCounts(ctx context.Context, packageIDs []string) (map[string][]RunnerCount, error) {
	out := map[string][]RunnerCount{}
	if len(packageIDs) == 0 {
		return out, nil
	}
	ph, args := dbutil.CHIn(packageIDs)
	err := r.footprintSelect(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				id string
				rc RunnerCount
				n  uint64
			)
			if err := rows.Scan(&id, &rc.Type, &n, &rc.Sample); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			rc.Count = int(n)
			out[id] = append(out[id], rc)
		}
		return rows.Err()
	}, fmt.Sprintf(packageRunnerKinds, footprintSample, ph), args...)
	if err != nil {
		return nil, fmt.Errorf("PackageRunnerCounts: %w", err)
	}
	return out, nil
}

// PackageRunningImages returns, per package, how many images shipping it a
// workload runs. A package with none is absent.
func (r *CHRepo) PackageRunningImages(ctx context.Context, packageIDs []string) (map[string]int, error) {
	out := map[string]int{}
	if len(packageIDs) == 0 {
		return out, nil
	}
	ph, args := dbutil.CHIn(packageIDs)
	err := r.footprintSelect(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				id string
				n  uint64
			)
			if err := rows.Scan(&id, &n); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			out[id] = int(n)
		}
		return rows.Err()
	}, fmt.Sprintf(packageRunningImages, ph, ph), append(args, args...)...)
	if err != nil {
		return nil, fmt.Errorf("PackageRunningImages: %w", err)
	}
	return out, nil
}

// ImageWorkloads returns each image's fresh running workloads, counted, with
// a sample. An image no workload runs is absent.
func (r *CHRepo) ImageWorkloads(ctx context.Context, imageIDs []string) (map[string]RunnerCount, error) {
	out := map[string]RunnerCount{}
	if len(imageIDs) == 0 {
		return out, nil
	}
	ph, args := dbutil.CHIn(imageIDs)
	err := r.footprintSelect(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				id string
				rc RunnerCount
				n  uint64
			)
			if err := rows.Scan(&id, &n, &rc.Sample); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			rc.Count = int(n)
			out[id] = rc
		}
		return rows.Err()
	}, fmt.Sprintf(imageWorkloads, footprintSample, ph), args...)
	if err != nil {
		return nil, fmt.Errorf("ImageWorkloads: %w", err)
	}
	return out, nil
}

func (r *CHRepo) footprintSelect(ctx context.Context, scan func(driver.Rows) error, query string, args ...any) error {
	qCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	qCtx = r.ch.WithQuerySettings(qCtx, map[string]any{"max_execution_time": 12})
	return r.ch.Select(qCtx, scan, query, args...)
}
