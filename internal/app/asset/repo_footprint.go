package asset

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/graphschema"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// incompleteImageRunners is each workload whose latest row says its running
// image set is incomplete (MetaRunningImageIDs), with the images that sweep
// resolved. Only an ECS service writes the key (TestRunningImageIDsWriters),
// so the read is that type's rows.
const incompleteImageRunners = `SELECT id, splitByChar(',', JSONExtractString(argMax(metadata, synced_at), '` + MetaRunningImageIDs + `')) AS resolved
	FROM assets WHERE type = 'ecs_service'
	GROUP BY id HAVING JSONHas(argMax(metadata, synced_at), '` + MetaRunningImageIDs + `')`

// unconfirmedRunsImage is the SQL form of unconfirmedRunner: the fresh
// runs_image edges, as (src_id, dst_id), from such a workload to an image it
// did not resolve. Each is an earlier deployment's or the unresolved
// container's, and which is unknown, so it is neither running nor stopped.
const unconfirmedRunsImage = `SELECT e.src_id, e.dst_id FROM graph_edges AS e
	INNER JOIN (` + incompleteImageRunners + `) AS w ON e.src_id = w.id
	WHERE e.edge_type = 'runs_image' AND ` + graphschema.EdgeFreshnessCond + ` AND NOT has(w.resolved, e.dst_id)`

// The running sets, over fresh edges only. An image runs when a workload has
// a fresh runs_image edge to it that its latest sweep re-read; an image linked
// only by unconfirmed edges (unconfirmedRunsImage) is linked but not known to
// run. A package runs when an image that ships it runs. A package installed on
// a host (a VM's runs_package edge) is installed on a machine, but whether a
// process loads it is not collected, so a host makes it neither running nor
// not running.
const (
	linkedImageIDs    = `SELECT dst_id FROM graph_edges WHERE edge_type = 'runs_image' AND dst_type = 'container_image' AND ` + graphschema.EdgeFreshnessCond
	runningImageIDs   = linkedImageIDs + ` AND (src_id, dst_id) NOT IN (` + unconfirmedRunsImage + `)`
	imagedPackageIDs  = `SELECT dst_id FROM graph_edges WHERE edge_type = 'runs_package' AND src_type = 'container_image' AND ` + graphschema.EdgeFreshnessCond
	hostedPackageIDs  = `SELECT dst_id FROM graph_edges WHERE edge_type = 'runs_package' AND src_type != 'container_image' AND ` + graphschema.EdgeFreshnessCond
	runningPackageIDs = imagedPackageIDs + ` AND src_id IN (` + runningImageIDs + `)`
	linkedPackageIDs  = imagedPackageIDs + ` AND src_id IN (` + linkedImageIDs + `)`
)

// runningCond is the SQL form of Footprint's running verdict (RunningVerdict),
// for packages and container images; every other type matches no state.
//
//   - yes: an image a workload runs, or a package such an image ships.
//   - no: measured only with a complete workload inventory (NoMeasurable): an
//     image no workload is linked to, or a package shipped only in images no
//     workload is linked to and installed on no host.
//   - unknown: every package and image that is neither, an image linked only
//     by unconfirmed edges included.
func runningCond(r RunningFilter) string {
	yes := `((type = 'container_image' AND id IN (` + runningImageIDs + `)) OR (type = 'package' AND id IN (` + runningPackageIDs + `)))`
	no := `((type = 'container_image' AND id NOT IN (` + linkedImageIDs + `)) OR (type = 'package' AND id IN (` + imagedPackageIDs + `) AND id NOT IN (` + linkedPackageIDs + `) AND id NOT IN (` + hostedPackageIDs + `)))`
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
	// workload runs, and the ones only unconfirmed edges link. Every %[1]s is
	// the page's package ids, so the inner sets are limited to their images.
	packageRunningImages = `SELECT dst_id, uniqExactIf(src_id, src_id IN (` + pageRunningImages + `)),
	  uniqExactIf(src_id, src_id IN (` + pageLinkedImages + `) AND src_id NOT IN (` + pageRunningImages + `))
	FROM graph_edges
	WHERE dst_id IN (%[1]s) AND edge_type = 'runs_package' AND src_type = 'container_image' AND ` + graphschema.EdgeFreshnessCond + `
	GROUP BY dst_id`
	pageLinkedImages = `SELECT dst_id FROM graph_edges WHERE edge_type = 'runs_image' AND ` + graphschema.EdgeFreshnessCond + `
	    AND dst_id IN (SELECT src_id FROM graph_edges WHERE dst_id IN (%[1]s) AND edge_type = 'runs_package' AND src_type = 'container_image' AND ` + graphschema.EdgeFreshnessCond + `)`
	pageRunningImages = pageLinkedImages + ` AND (src_id, dst_id) NOT IN (` + unconfirmedRunsImage + `)`

	// imageWorkloads counts each image's fresh running workloads, with a few,
	// and the workloads only an unconfirmed edge links. %d is the sample
	// size, %s the image ids.
	imageWorkloads = `SELECT dst_id, uniqExactIf(src_id, confirmed), groupUniqArrayIf(%d)(src_id, confirmed), uniqExactIf(src_id, NOT confirmed)
	FROM (SELECT dst_id, src_id, (src_id, dst_id) NOT IN (` + unconfirmedRunsImage + `) AS confirmed
	  FROM graph_edges
	  WHERE dst_id IN (%s) AND edge_type = 'runs_image' AND ` + graphschema.EdgeFreshnessCond + `)
	GROUP BY dst_id`
)

// footprintSample is how many locations of each kind a row names.
const footprintSample = 3

// RunnerCount is how many fresh runners of one type a package has, with a
// sample of their ids. For an image's workloads (ImageWorkloads), Count and
// Sample are the workloads that run it, and Unconfirmed the ones only an
// unconfirmed edge links (unconfirmedRunner): not known to run it, nor not to.
type RunnerCount struct {
	Type        string
	Count       int
	Sample      []string
	Unconfirmed int
}

// ImageRuns is how many of a package's images a workload runs, and how many
// others only unconfirmed edges link to a workload (unconfirmedRunner).
type ImageRuns struct {
	Running     int
	Unconfirmed int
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
// workload runs and how many only unconfirmed edges link. A package shipped
// in no image is absent.
func (r *CHRepo) PackageRunningImages(ctx context.Context, packageIDs []string) (map[string]ImageRuns, error) {
	out := map[string]ImageRuns{}
	if len(packageIDs) == 0 {
		return out, nil
	}
	ph, args := dbutil.CHIn(packageIDs)
	// Each %[1]s placeholder list binds the same ids.
	var bound []any
	for range strings.Count(packageRunningImages, "%[1]s") {
		bound = append(bound, args...)
	}
	err := r.footprintSelect(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				id                   string
				running, unconfirmed uint64
			)
			if err := rows.Scan(&id, &running, &unconfirmed); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			out[id] = ImageRuns{Running: int(running), Unconfirmed: int(unconfirmed)}
		}
		return rows.Err()
	}, fmt.Sprintf(packageRunningImages, ph), bound...)
	if err != nil {
		return nil, fmt.Errorf("PackageRunningImages: %w", err)
	}
	return out, nil
}

// ImageWorkloads returns each image's fresh workloads: the ones that run it,
// counted, with a sample, and the ones only an unconfirmed edge links. An
// image no workload is linked to is absent.
func (r *CHRepo) ImageWorkloads(ctx context.Context, imageIDs []string) (map[string]RunnerCount, error) {
	out := map[string]RunnerCount{}
	if len(imageIDs) == 0 {
		return out, nil
	}
	ph, args := dbutil.CHIn(imageIDs)
	err := r.footprintSelect(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				id             string
				rc             RunnerCount
				n, unconfirmed uint64
			)
			if err := rows.Scan(&id, &n, &rc.Sample, &unconfirmed); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			rc.Count, rc.Unconfirmed = int(n), int(unconfirmed)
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
