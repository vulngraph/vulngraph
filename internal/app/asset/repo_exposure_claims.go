package asset

import "github.com/vulngraph/vulngraph/internal/graphschema"

// exposureClaimingIDs selects the assets whose fresh exposed_to_internet edges
// claim exposure: the latest version of an edge counts unless it is graded
// public_access none, the SQL form of edgeExposureClaim (ExposureEdgeTier reads
// a missing or unreadable grade as possible). The list's internet-facing
// filter applies it, so the filter, the list rows and the asset read agree.
// The aggregation is over exposure edges only.
const exposureClaimingIDs = `id IN (SELECT src_id FROM (
		SELECT src_id, argMax(properties, synced_at) AS props FROM graph_edges
		WHERE edge_type = 'exposed_to_internet' AND ` + graphschema.EdgeFreshnessCond + `
		GROUP BY src_id, dst_id)
	WHERE NOT (isValidJSON(props) AND JSONType(props) = 'Object' AND JSONHas(props, 'public_access') AND
		JSONExtractString(arrayLast(kv -> kv.1 = 'public_access', JSONExtractKeysAndValuesRaw(props)).2) = 'none'))`
