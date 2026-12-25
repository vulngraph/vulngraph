package finding

import (
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// notVerifiedDeadOrExcluded is notVerifiedDead that also drops a resource
// whose latest asset row lies in an excluded scope: a region its collecting
// connector (metadata prov_connector_id) no longer reads, by an admin's
// choice. Its stored inventory is last known, never re-checked, so its
// findings do not fail a control whose scope statement says the region is
// not assessed. n is the number of scopes, each bound as (connector, region).
func notVerifiedDeadOrExcluded(n int) string {
	tuples := strings.TrimSuffix(strings.Repeat("(?, ?), ", n), ", ")
	return `resource_id NOT IN (
		SELECT id FROM (
			SELECT id, asset_type AS type, latest_seen AS last_seen, asset_region, asset_connector FROM (
				SELECT id, argMax(type, synced_at) AS asset_type, max(last_seen) AS latest_seen,
					argMax(region, synced_at) AS asset_region,
					argMax(JSONExtractString(metadata, 'prov_connector_id'), synced_at) AS asset_connector
				FROM assets
				WHERE id IN (SELECT resource_id FROM open_findings WHERE resource_id != '')
				GROUP BY id
			)
		) WHERE NOT (` + asset.EphemeralLivenessCond + `) OR (asset_connector, asset_region) IN (` + tuples + `)
	)`
}

// excluding rewrites a compliance read whose liveness gate is notVerifiedDead
// to drop the excluded scopes' resources too, appending their pairs to args.
// The gate has no placeholders, so the pairs bind right after every argument
// before it: a read that binds more after the gate (openGradeCounts) passes
// only the earlier args and appends the later ones to the result. A query
// without exactly one gate is an error, never a read that quietly keeps the
// excluded findings.
func excluding(query string, args []any, excl []ExcludedScope) (string, []any, error) {
	if len(excl) == 0 {
		return query, args, nil
	}
	if n := strings.Count(query, notVerifiedDead); n != 1 {
		return "", nil, fmt.Errorf("excluding: the read holds %d liveness gates, want 1", n)
	}
	query = strings.Replace(query, notVerifiedDead, notVerifiedDeadOrExcluded(len(excl)), 1)
	out := append([]any{}, args...)
	for _, e := range excl {
		out = append(out, e.ConnectorID, e.Region)
	}
	return query, out, nil
}

// liveResourceCondFor is the drill-down's liveness condition for checkID and
// its args: liveResourceCond, plus, when scopes are excluded, a resource in
// one of them, so the drill-down never lists a resource whose finding the
// control rollup does not count.
func liveResourceCondFor(checkID string, excl []ExcludedScope) (string, []any) {
	if len(excl) == 0 {
		return liveResourceCond, []any{checkID}
	}
	tuples := strings.TrimSuffix(strings.Repeat("(?, ?), ", len(excl)), ", ")
	cond := `(argMax(f.resource_id, f.synced_at) = '' OR argMax(f.resource_id, f.synced_at) NOT IN (
		SELECT id FROM (
			SELECT id, asset_type AS type, latest_seen AS last_seen, asset_region, asset_connector FROM (
				SELECT id, argMax(type, synced_at) AS asset_type, max(last_seen) AS latest_seen,
					argMax(region, synced_at) AS asset_region,
					argMax(JSONExtractString(metadata, 'prov_connector_id'), synced_at) AS asset_connector
				FROM assets
				WHERE id IN (SELECT resource_id FROM findings WHERE check_id = ? AND resource_id != '' AND ` + NotAlertOnlyCond + `)
				GROUP BY id
			)
		) WHERE NOT (` + asset.EphemeralLivenessCond + `) OR (asset_connector, asset_region) IN (` + tuples + `)
	))`
	args := []any{checkID}
	for _, e := range excl {
		args = append(args, e.ConnectorID, e.Region)
	}
	return cond, args
}
