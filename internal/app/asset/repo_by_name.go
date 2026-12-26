package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// assetIDsByName selects the ids of the assets whose latest row is named
// exactly name, newest first, reading only the base table's name, type,
// last_seen and synced_at. The candidate subquery is an equality predicate,
// never a substring scan; argMax(name) then decides, so an asset renamed away
// no longer matches through a stale row. inventoryReadCond keeps an IaC
// declaration (a declared_* row naming the same role) from resolving in place
// of the resource, and a dead ephemeral resource from resolving at all. No
// derivation table is read here: FindByExactName hydrates the matches by id
// (ByIDs), whose read narrows the derivations to those ids. Args: name twice,
// then the limit.
var assetIDsByName = `SELECT id FROM assets
	WHERE id IN (SELECT id FROM assets WHERE name = ?) AND ` + inventoryReadCond + `
	GROUP BY id
	HAVING argMax(name, synced_at) = ?
	ORDER BY max(last_seen) DESC, id
	LIMIT ?`

// FindByExactName returns every asset whose current name equals name
// exactly, newest first, bounded by limit. WHERE name = ? is an equality
// predicate, not a substring scan — see resolveCandidates' comment
// (service.go) for why ResolveID needs this instead of the free-text Search
// fallback: an exact-name requirement gains nothing from ILIKE's wildcard
// cost.
func (r *CHRepo) FindByExactName(ctx context.Context, name string, limit int) ([]Asset, error) {
	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var ids []string
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			ids = append(ids, id)
		}
		return rows.Err()
	}, assetIDsByName, name, name, limit)
	if err != nil {
		return nil, fmt.Errorf("FindByExactName: %w", err)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	hydrated, err := r.byIDsCtx(qCtx, ids)
	if err != nil {
		return nil, fmt.Errorf("FindByExactName: %w", err)
	}
	byID := make(map[string]Asset, len(hydrated))
	for _, a := range hydrated {
		byID[a.ID] = a
	}
	out := make([]Asset, 0, len(ids))
	for _, id := range ids {
		if a, ok := byID[id]; ok {
			out = append(out, a)
		}
	}
	return out, nil
}
