package asset

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// These reads return distinct endpoints, not every edge/version on the way to
// them. DISTINCT LIMIT can stop while streaming; a LIMIT after argMax would
// still aggregate the entire fan-out. One extra endpoint proves truncation.
const (
	lineageSources = `SELECT DISTINCT src_id, src_type FROM graph_edges
		WHERE dst_id IN (%s) AND edge_type = ? AND ` + graphschema.EdgeFreshnessCond + ` LIMIT ?`
	lineageTargets = `SELECT DISTINCT dst_id, dst_type FROM graph_edges
		WHERE src_id IN (%s) AND edge_type = ? AND ` + graphschema.EdgeFreshnessCond + ` LIMIT ?`
	// Use the last matching key, like Go's map decoding. Confirmed is something
	// an edge has to say: an absent tier or an empty properties column is not it.
	confirmedExposureFrom = ` FROM (SELECT src_id, argMax(properties, synced_at) AS props FROM graph_edges
		WHERE src_id IN (%s) AND edge_type = 'exposed_to_internet' AND ` + graphschema.EdgeFreshnessCond + `
		GROUP BY src_id, dst_id)
        WHERE isValidJSON(props) AND JSONType(props) = 'Object' AND
        JSONHas(props, 'public_access') AND JSONExtractString(arrayLast(kv -> kv.1 = 'public_access', JSONExtractKeysAndValuesRaw(props)).2) = 'confirmed'`
)

// repoListingWindow is how far behind the newest repository row a repository's
// last_seen may be and still count as listed by the latest sweep: an unchanged
// repository is re-stamped at most every RestampWriteInterval, a connector in
// back-off syncs up to 12 hours apart, and the default sync interval is 2
// hours. A repository deleted from the installation stops being stamped and
// leaves the count after this window instead of lingering for the table's TTL.
const repoListingWindow = RestampWriteInterval + 14*time.Hour

// repoSBOMCoverageCounts counts repositories of the latest listing by the
// sbom_coverage their newest row carries. uniqExact(id): the table's dedup key
// is (type, id), so count() could count one repository twice.
var repoSBOMCoverageCounts = `SELECT cov, uniqExact(id) FROM (
	SELECT id, argMax(JSONExtractString(metadata, '` + MetaSBOMCoverage + `'), synced_at) AS cov, max(last_seen) AS seen
	FROM assets
	WHERE type = 'github_repo' AND ` + inventoryReadCond + `
	GROUP BY id
) WHERE seen > (SELECT max(last_seen) FROM assets WHERE type = 'github_repo') - INTERVAL ` + strconv.Itoa(int(repoListingWindow.Seconds())) + ` SECOND
GROUP BY cov`

// RepoSBOMCoverage counts repositories whose SBOM was read and those whose was
// not, and those without a dependency graph apart. A repository stamped archived
// is not expected to have one.
func (r *CHRepo) RepoSBOMCoverage(ctx context.Context) (RepoSBOMCoverage, error) {
	ctx, cancel := r.lineageContext(ctx)
	defer cancel()
	var out RepoSBOMCoverage
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var coverage string
			var n uint64
			if err := rows.Scan(&coverage, &n); err != nil {
				return err
			}
			switch coverage {
			case SBOMCoverageComplete:
				out.Read += n
			case SBOMCoverageNotEnabled:
				out.NotEnabled += n
			case SBOMCoverageArchived:
			default:
				out.Unread += n
			}
		}
		return nil
	}, repoSBOMCoverageCounts)
	if err != nil {
		return RepoSBOMCoverage{}, fmt.Errorf("RepoSBOMCoverage: %w", err)
	}
	return out, nil
}

func (r *CHRepo) lineageContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	return r.ch.WithQuerySettings(ctx, map[string]any{
		"max_execution_time": 5, "max_memory_usage": 128 << 20,
		"max_rows_to_read": 50_000_000, "read_overflow_mode": "throw",
	}), cancel
}

func (r *CHRepo) LineageSources(ctx context.Context, ids []string, edgeType string, limit int) ([]Edge, bool, error) {
	return r.lineageEndpoints(ctx, ids, edgeType, limit, true)
}

func (r *CHRepo) LineageTargets(ctx context.Context, ids []string, edgeType string, limit int) ([]Edge, bool, error) {
	return r.lineageEndpoints(ctx, ids, edgeType, limit, false)
}

func (r *CHRepo) lineageEndpoints(ctx context.Context, ids []string, edgeType string, limit int, incoming bool) ([]Edge, bool, error) {
	if len(ids) > 1000 || limit < 1 || limit > 1000 || edgeType == "" {
		return nil, false, fmt.Errorf("lineage: invalid read bounds")
	}
	if len(ids) == 0 {
		return nil, false, nil
	}
	ctx, cancel := r.lineageContext(ctx)
	defer cancel()
	in, args := dbutil.CHIn(ids)
	args = append(args, edgeType, limit+1)
	query := lineageTargets
	if incoming {
		query = lineageSources
	}
	var edges []Edge
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			e := Edge{EdgeType: edgeType}
			id, typ := &e.DstID, &e.DstType
			if incoming {
				id, typ = &e.SrcID, &e.SrcType
			}
			if err := rows.Scan(id, typ); err != nil {
				return err
			}
			edges = append(edges, e)
		}
		return nil
	}, fmt.Sprintf(query, in), args...)
	if err != nil {
		return nil, false, fmt.Errorf("lineage: %w", err)
	}
	truncated := len(edges) > limit
	return edges[:min(len(edges), limit)], truncated, nil
}

func (r *CHRepo) AnyConfirmedExposure(ctx context.Context, ids []string) (bool, error) {
	if len(ids) > 1000 {
		return false, fmt.Errorf("AnyConfirmedExposure: too many endpoints")
	}
	if len(ids) == 0 {
		return false, nil
	}
	ctx, cancel := r.lineageContext(ctx)
	defer cancel()
	in, args := dbutil.CHIn(ids)
	exposed := false
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		exposed = rows.Next()
		return nil
	}, fmt.Sprintf("SELECT src_id"+confirmedExposureFrom+" LIMIT 1", in), args...)
	if err != nil {
		return false, fmt.Errorf("AnyConfirmedExposure: %w", err)
	}
	return exposed, nil
}

// ConfirmedExposureIDs returns each directly exposed member once. The result
// cannot exceed the input cardinality, however many matching destinations exist.
func (r *CHRepo) ConfirmedExposureIDs(ctx context.Context, ids []string) ([]string, error) {
	if len(ids) > 1000 {
		return nil, fmt.Errorf("ConfirmedExposureIDs: too many endpoints")
	}
	if len(ids) == 0 {
		return nil, nil
	}
	ctx, cancel := r.lineageContext(ctx)
	defer cancel()
	in, args := dbutil.CHIn(ids)
	var confirmed []string
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			confirmed = append(confirmed, id)
		}
		return nil
	}, fmt.Sprintf("SELECT DISTINCT src_id"+confirmedExposureFrom, in), args...)
	if err != nil {
		return nil, fmt.Errorf("ConfirmedExposureIDs: %w", err)
	}
	return confirmed, nil
}
