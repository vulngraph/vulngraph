package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/app/asset"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// openResourcesByCheck lists, per check_id, the distinct resources with an
// open live finding, under exactly distinctCheckIDs' definition of open and
// alive (shared CTE and liveness gate): a compliance export counting failing
// resources must not disagree with the rollup that called the check failing.
// A SourceIaC finding names the repository that declares a resource, not a
// failing resource, and never fails a check, so it is not counted.
// Discover matching identities using the check index, then validate their current check.
//
// The unnamed flag says whether a live finding of the check names no resource:
// distinctCheckIDs counts such a finding as live (its liveness is unknown), so
// it is evidence no per-resource decision can account for.
const openResourcesByCheck = openFindingsCTE + `
	SELECT check_id, groupUniqArrayIf(resource_id, resource_id != ''), toUInt8(countIf(resource_id = '') > 0)
	FROM open_findings
	WHERE source != '` + SourceIaC + `' AND (resource_id = '' OR ` + notVerifiedDead + `)
	GROUP BY check_id`

// openResourceCounts counts distinct live resources per control and per
// check in one aggregation (grouping sets), over openResourcesByCheck's set of
// open live findings, without reading any resource ID out. Each finding joins
// to every control whose pairs (bound as two parallel arrays: controls, then
// their checks) name its check, so a resource failing two checks of one
// control counts once for it.
const openResourceCounts = openFindingsCTE + `
	SELECT ctl, check_id, uniqExactIf(resource_id, resource_id != ''), toUInt8(countIf(resource_id = '') > 0)
	FROM (
		SELECT check_id, resource_id, arrayJoin(arrayFilter((c, k) -> k = check_id, ?, ?)) AS ctl
		FROM open_findings
		WHERE source != '` + SourceIaC + `' AND (resource_id = '' OR ` + notVerifiedDead + `)
	)
	GROUP BY GROUPING SETS ((ctl), (check_id))`

// liveResourceCond keeps a collapsed finding whose latest resource is not
// verified gone, by notVerifiedDead's rule (a matched assets row whose
// liveness is false), scoped to the resources of the one check (bound once);
// a finding naming no resource stays, as it does in OpenCheckIDs. The inner
// projection renames before EphemeralLivenessCond reads type/last_seen, as
// notVerifiedDead does.
const liveResourceCond = `(argMax(f.resource_id, f.synced_at) = '' OR argMax(f.resource_id, f.synced_at) NOT IN (
		SELECT id FROM (
			SELECT id, asset_type AS type, latest_seen AS last_seen FROM (
				SELECT id, argMax(type, synced_at) AS asset_type, max(last_seen) AS latest_seen
				FROM assets
				WHERE id IN (SELECT resource_id FROM findings WHERE check_id = ? AND resource_id != '' AND ` + NotAlertOnlyCond + `)
				GROUP BY id
			)
		) WHERE NOT (` + asset.EphemeralLivenessCond + `)
	))`

// openResourcesTimeout bounds the export read: it aggregates every open
// finding of the requested checks.
const openResourcesTimeout = 30 * time.Second

// OpenResourcesByCheck returns check_id → distinct resource IDs with an open
// live finding, for the given checks. A check with no open resource-bearing
// finding is absent from the map.
func (r *CHRepo) OpenResourcesByCheck(ctx context.Context, checkIDs []string, excl []ExcludedScope) (map[string][]string, error) {
	sets, err := r.OpenResourceSets(ctx, checkIDs, excl)
	if err != nil {
		return nil, fmt.Errorf("OpenResourcesByCheck: %w", err)
	}
	return namedResources(sets), nil
}

// namedResources is sets reduced to the checks with a named resource.
func namedResources(sets map[string]CheckResources) map[string][]string {
	out := map[string][]string{}
	for id, cr := range sets {
		if len(cr.Resources) > 0 {
			out[id] = cr.Resources
		}
	}
	return out
}

// OpenResourceSets returns, per check with an open live finding among
// checkIDs, the distinct resources those findings name and whether one of them
// names none.
func (r *CHRepo) OpenResourceSets(ctx context.Context, checkIDs []string, excl []ExcludedScope) (map[string]CheckResources, error) {
	out := map[string]CheckResources{}
	if len(checkIDs) == 0 {
		return out, nil
	}
	qCtx, cancel := context.WithTimeout(ctx, openResourcesTimeout)
	defer cancel()
	ph, args := dbutil.CHIn(checkIDs)
	candidates := fmt.Sprintf(checkCandidates, "check_id IN ("+ph+")")
	query, args, err := excluding(fmt.Sprintf(openResourcesByCheck, candidates, "check_id IN ("+ph+")"), append(args, args...), excl)
	if err != nil {
		return nil, fmt.Errorf("OpenResourceSets: %w", err)
	}
	err = r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			var resources []string
			var unnamed uint8
			if err := rows.Scan(&id, &resources, &unnamed); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			out[id] = CheckResources{Resources: resources, Unnamed: unnamed != 0}
		}
		return rows.Err()
	}, query, args...)
	if err != nil {
		return nil, fmt.Errorf("OpenResourceSets: %w", err)
	}
	return out, nil
}

// OpenResourceCounts returns, for the given control/check pairs, the distinct
// resources with an open live finding per control and per check (a check or
// control with none is absent), and whether one of their findings names no
// resource.
func (r *CHRepo) OpenResourceCounts(ctx context.Context, pairs []ControlCheck, excl []ExcludedScope) (byControl, byCheck map[string]ResourceCount, err error) {
	byControl, byCheck = map[string]ResourceCount{}, map[string]ResourceCount{}
	if len(pairs) == 0 {
		return byControl, byCheck, nil
	}
	qCtx, cancel := context.WithTimeout(ctx, openResourcesTimeout)
	defer cancel()
	seen := map[string]bool{}
	var checks []string
	ctls, keys := make([]string, 0, len(pairs)), make([]string, 0, len(pairs))
	for _, p := range pairs {
		ctls, keys = append(ctls, p.Control), append(keys, p.Check)
		if !seen[p.Check] {
			seen[p.Check] = true
			checks = append(checks, p.Check)
		}
	}
	ph, args := dbutil.CHIn(checks)
	candidates := fmt.Sprintf(checkCandidates, "check_id IN ("+ph+")")
	query, args, err := excluding(fmt.Sprintf(openResourceCounts, candidates, "check_id IN ("+ph+")"), append(append(args, args...), ctls, keys), excl)
	if err != nil {
		return nil, nil, fmt.Errorf("OpenResourceCounts: %w", err)
	}
	err = r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var ctl, check string
			var n uint64 // uniqExact is UInt64; downcast explicitly (CLAUDE.md)
			var unnamed uint8
			if err := rows.Scan(&ctl, &check, &n, &unnamed); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			rc := ResourceCount{Resources: int(n), Unnamed: unnamed != 0}
			switch {
			case ctl != "":
				byControl[ctl] = rc
			case check != "":
				byCheck[check] = rc
			}
		}
		return rows.Err()
	}, query, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("OpenResourceCounts: %w", err)
	}
	return byControl, byCheck, nil
}
