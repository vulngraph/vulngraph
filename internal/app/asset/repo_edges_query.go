package asset

import (
	"fmt"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// edgesOutBatchQuery reads every fresh edge of one type out of the ids bound
// at placeholders. Uncapped: its callers (runtime impact, base images,
// exposure claims, package routing, provenance, locations) read every edge.
func edgesOutBatchQuery(placeholders string) string {
	return fmt.Sprintf(
		`SELECT src_id, src_type, dst_id, dst_type, edge_type, argMax(properties, synced_at)
		FROM graph_edges WHERE src_id IN (%s) AND edge_type = ? AND `+graphschema.EdgeFreshnessCond+`
		GROUP BY src_id, src_type, dst_id, dst_type, edge_type`,
		placeholders,
	)
}

// edgesIntoTypesQuery reads the fresh edges of the types bound at
// placeholders into one id: the dependents read. It returns at most
// graphschema.MaxDependentEdges+1 rows, so a read that returns more than
// MaxDependentEdges was cut and its count is a floor.
func edgesIntoTypesQuery(placeholders string) string {
	return fmt.Sprintf(
		`SELECT src_id, src_type, dst_id, dst_type, edge_type, argMax(properties, synced_at)
		FROM graph_edges WHERE dst_id = ? AND edge_type IN (%s) AND `+graphschema.EdgeFreshnessCond+`
		GROUP BY src_id, src_type, dst_id, dst_type, edge_type
		ORDER BY src_id, edge_type LIMIT %d`,
		placeholders, graphschema.MaxDependentEdges+1,
	)
}
