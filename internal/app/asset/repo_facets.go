package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// The facet counts of the Assets page filters, from full-table reads of the
// gated inventory (the only reads FINAL is tolerable for), each counting
// distinct ids (uniqExact, never count(): see assetSummary). Each is read
// estate-wide and per kind in the same pass (grouping sets crossed with the
// kind), so a kind tab shows its own counts without a filtered FINAL scan.
// They are not narrowed by the page's other filters, which would make each a
// filtered FINAL scan per keystroke.

// kindExpr is KindOf in SQL. The type lists are hard-coded literals.
var kindExpr = `multiIf(type IN (` + quotedCSV(KindTypes[KindCode]) + `), 'code', type IN (` +
	quotedCSV(KindTypes[KindSoftware]) + `), 'software', type IN (` +
	quotedCSV(KindTypes[KindIdentity]) + `), 'identity', 'resource')`

// assetFacetDims counts the inventory by provider, type, kind, account and
// region, and in total, estate-wide and the provider, account and region per
// kind, in one pass (a type is of one kind, so its count is its kind's).
// grouping(col) is 0 for the column the row is grouped by; Facets fails on any
// other combination, as Summary does.
var assetFacetDims = `SELECT provider, type, kind, account_id, region, uniqExact(id) AS n,
		grouping(provider), grouping(type), grouping(kind), grouping(account_id), grouping(region)
	FROM (SELECT id, provider, type, ` + kindExpr + ` AS kind, account_id, region
		FROM assets FINAL WHERE ` + inventoryReadCond + `)
	GROUP BY GROUPING SETS ((provider), (type), (kind), (account_id), (region), (),
		(kind, provider), (kind, account_id), (kind, region))`

// assetTagKeyFacets counts the assets carrying each tag key, most used first,
// estate-wide (the empty kind) and per kind, each list bounded by the limit.
var assetTagKeyFacets = `SELECT kind, k, uniqExact(id) AS n
	FROM (SELECT id, ` + kindExpr + ` AS kind, tags FROM assets FINAL WHERE ` + inventoryReadCond + `)
	ARRAY JOIN mapKeys(tags) AS k
	GROUP BY GROUPING SETS ((kind, k), (k))
	ORDER BY n DESC, k LIMIT ? BY kind`

// assetTagValueFacets counts the values of one tag key among live inventory.
// The ids carrying the key in any stored version are read through the
// tag-key index; each one's current version is collapsed by argMax (a
// filtered read, so never FINAL), gated by inventoryReadCond, and counted only
// when that version still carries the key, within one kind when the kind
// argument is set. Args: the key three times (the value read, the index probe,
// the current-version check), the kind twice (empty for every kind) and the limit.
var assetTagValueFacets = `SELECT v, uniqExact(id) AS n FROM (
		SELECT id, argMax(type, synced_at) AS type, argMax(last_seen, synced_at) AS last_seen,
			argMax(tags, synced_at) AS cur_tags, cur_tags[?] AS v
		FROM assets WHERE id IN (SELECT id FROM assets WHERE has(` + tagKeysExpr + `, ?))
		GROUP BY id)
	WHERE ` + inventoryReadCond + ` AND mapContains(cur_tags, ?) AND (? = '' OR ` + kindExpr + ` = ?)
	GROUP BY v ORDER BY n DESC, v LIMIT ?`

// assetOwnerFacets counts assets by normalised tag owner, estate-wide (as
// the empty kind) and per kind; %s is ownerTagExpr.
var assetOwnerFacets = `SELECT kind, o, uniqExact(id) AS n FROM (
		SELECT id, ` + kindExpr + ` AS kind, %s AS o FROM assets FINAL WHERE ` + inventoryReadCond + `)
	WHERE o != '' GROUP BY GROUPING SETS ((kind, o), (o)) ORDER BY n DESC, o LIMIT ? BY kind`

// assetOwnerLikeTagKeys counts the assets carrying each tag key whose name
// reads as an owner (ownerLikeKeyPattern, bound as the first arg), most used
// first. A full-table read of the gated inventory, like assetTagKeyFacets;
// the key pattern prunes the array join before the grouping.
var assetOwnerLikeTagKeys = `SELECT k, uniqExact(id) AS n
	FROM assets FINAL ARRAY JOIN mapKeys(tags) AS k
	WHERE ` + inventoryReadCond + ` AND match(k, ?)
	GROUP BY k ORDER BY n DESC, k LIMIT ?`

// cloudAccountNames names each account by its cloud_account anchor row (the
// collector writes the account's name, or its id when it has none). A label
// lookup over one type, not an inventory listing: an account whose anchor is
// stale is still that account.
const cloudAccountNames = `SELECT account_id, argMax(name, synced_at) FROM assets
	WHERE type = 'cloud_account' AND account_id != '' GROUP BY account_id LIMIT ?`

// facetLimit bounds each list facet (tag keys, tag values, owners); the
// extra row read proves truncation.
const (
	facetLimit       = 200
	accountNameLimit = 5000
)

// FacetCount is one value of a facet and the assets holding it.
type FacetCount struct {
	Value string
	Count int
}

// FacetDims are the dimension counts of the inventory. Kinds holds the same
// counts within each kind (its ByKind nil), so a kind tab's filters count
// what selecting them returns in that tab.
type FacetDims struct {
	Total      int
	ByProvider map[string]int
	ByType     map[string]int
	ByKind     map[string]int
	ByAccount  map[string]int
	ByRegion   map[string]int
	Kinds      map[Kind]FacetDims
}

// newFacetDims is an empty FacetDims with its maps made.
func newFacetDims() FacetDims {
	return FacetDims{ByProvider: map[string]int{}, ByType: map[string]int{}, ByAccount: map[string]int{}, ByRegion: map[string]int{}}
}

// FacetDims counts the live inventory by each filter dimension, estate-wide
// and per kind.
func (r *CHRepo) FacetDims(ctx context.Context) (FacetDims, error) {
	out := newFacetDims()
	out.ByKind = map[string]int{}
	perKind := map[Kind]FacetDims{}
	inKind := func(kind string) FacetDims {
		d, ok := perKind[Kind(kind)]
		if !ok {
			d = newFacetDims()
			perKind[Kind(kind)] = d
		}
		return d
	}
	sawTotal := false
	err := r.facetSelect(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				provider, typ, kind, account, region string
				n                                    uint64
				g                                    [5]uint64
			)
			if err := rows.Scan(&provider, &typ, &kind, &account, &region, &n, &g[0], &g[1], &g[2], &g[3], &g[4]); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			switch g {
			case [5]uint64{0, 1, 1, 1, 1}:
				out.ByProvider[provider] = int(n)
			case [5]uint64{1, 0, 1, 1, 1}:
				out.ByType[typ] = int(n)
			case [5]uint64{1, 1, 0, 1, 1}:
				out.ByKind[kind] = int(n)
			case [5]uint64{1, 1, 1, 0, 1}:
				out.ByAccount[account] = int(n)
			case [5]uint64{1, 1, 1, 1, 0}:
				out.ByRegion[region] = int(n)
			case [5]uint64{1, 1, 1, 1, 1}:
				out.Total, sawTotal = int(n), true
			case [5]uint64{0, 1, 0, 1, 1}:
				inKind(kind).ByProvider[provider] = int(n)
			case [5]uint64{1, 1, 0, 0, 1}:
				inKind(kind).ByAccount[account] = int(n)
			case [5]uint64{1, 1, 0, 1, 0}:
				inKind(kind).ByRegion[region] = int(n)
			default:
				return fmt.Errorf("unexpected grouping flags %v: assetFacetDims and this switch have drifted", g)
			}
		}
		return rows.Err()
	}, assetFacetDims)
	if err != nil {
		return FacetDims{}, fmt.Errorf("FacetDims: %w", err)
	}
	if !sawTotal {
		return FacetDims{}, fmt.Errorf("FacetDims: no grand-total row in result")
	}
	out.Kinds = splitByKind(out, perKind)
	return out, nil
}

// splitByKind completes the per-kind counts: each kind's total is its ByKind
// count, and its types are the estate's of that kind (a type is of one kind).
func splitByKind(all FacetDims, perKind map[Kind]FacetDims) map[Kind]FacetDims {
	out := map[Kind]FacetDims{}
	for _, k := range Kinds {
		d, ok := perKind[k]
		if !ok {
			d = newFacetDims()
		}
		d.Total = all.ByKind[string(k)]
		out[k] = d
	}
	for typ, n := range all.ByType {
		out[KindOf(typ)].ByType[typ] = n
	}
	return out
}

// FacetList is one list facet (tag keys, owners), most used first, and
// whether it was cut at facetLimit.
type FacetList struct {
	Items     []FacetCount
	Truncated bool
}

// FacetLists is a list facet estate-wide (key "") and per kind.
type FacetLists map[Kind]FacetList

// TagKeyFacets returns the most used tag keys, estate-wide and per kind.
func (r *CHRepo) TagKeyFacets(ctx context.Context) (FacetLists, error) {
	out, err := r.facetCountsByKind(ctx, assetTagKeyFacets, facetLimit+1)
	if err != nil {
		return nil, fmt.Errorf("TagKeyFacets: %w", err)
	}
	return out, nil
}

// facetCountsByKind reads (kind, value, count) rows, each kind's list at most
// facetLimit+1 long (LIMIT BY), and cuts each to facetLimit, saying where it
// was cut. Every kind has a list, empty when nothing in it counted.
func (r *CHRepo) facetCountsByKind(ctx context.Context, query string, args ...any) (FacetLists, error) {
	raw := map[Kind][]FacetCount{}
	err := r.facetSelect(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				kind string
				fc   FacetCount
				n    uint64
			)
			if err := rows.Scan(&kind, &fc.Value, &n); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			fc.Count = int(n)
			raw[Kind(kind)] = append(raw[Kind(kind)], fc)
		}
		return rows.Err()
	}, query, args...)
	if err != nil {
		return nil, err
	}
	return cutFacetLists(raw), nil
}

// cutFacetLists cuts each kind's list (and the estate's, key "") to
// facetLimit; the extra row read proves truncation.
func cutFacetLists(raw map[Kind][]FacetCount) FacetLists {
	out := FacetLists{}
	for _, k := range append([]Kind{""}, Kinds...) {
		items := raw[k]
		out[k] = FacetList{Items: items[:min(len(items), facetLimit)], Truncated: len(items) > facetLimit}
	}
	return out
}

// TagValueFacets returns the most used values of one tag key, within kind
// when it is set.
func (r *CHRepo) TagValueFacets(ctx context.Context, key string, kind Kind) ([]FacetCount, bool, error) {
	out, err := r.facetCounts(ctx, assetTagValueFacets, key, key, key, string(kind), string(kind), facetLimit+1)
	if err != nil {
		return nil, false, fmt.Errorf("TagValueFacets: %w", err)
	}
	return out[:min(len(out), facetLimit)], len(out) > facetLimit, nil
}

// OwnerFacets returns the most common tag owners, by the owner keys,
// estate-wide and per kind.
func (r *CHRepo) OwnerFacets(ctx context.Context, keys []string) (FacetLists, error) {
	if len(keys) == 0 {
		return cutFacetLists(nil), nil
	}
	expr, args := ownerTagExpr(keys)
	out, err := r.facetCountsByKind(ctx, fmt.Sprintf(assetOwnerFacets, expr), append(args, facetLimit+1)...)
	if err != nil {
		return nil, fmt.Errorf("OwnerFacets: %w", err)
	}
	return out, nil
}

// OwnerLikeTagKeys returns the most used tag keys whose name reads as an
// owner (OwnerLikeTagKey); truncated means more exist.
func (r *CHRepo) OwnerLikeTagKeys(ctx context.Context) ([]FacetCount, bool, error) {
	out, err := r.facetCounts(ctx, assetOwnerLikeTagKeys, ownerLikeKeyPattern, facetLimit+1)
	if err != nil {
		return nil, false, fmt.Errorf("OwnerLikeTagKeys: %w", err)
	}
	return out[:min(len(out), facetLimit)], len(out) > facetLimit, nil
}

// AccountNames returns each account's name where its anchor row names it
// (a name equal to the id is no name).
func (r *CHRepo) AccountNames(ctx context.Context) (map[string]string, error) {
	out := map[string]string{}
	err := r.facetSelect(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id, name string
			if err := rows.Scan(&id, &name); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			if name != "" && name != id {
				out[id] = name
			}
		}
		return rows.Err()
	}, cloudAccountNames, accountNameLimit)
	if err != nil {
		return nil, fmt.Errorf("AccountNames: %w", err)
	}
	return out, nil
}

func (r *CHRepo) facetCounts(ctx context.Context, query string, args ...any) ([]FacetCount, error) {
	var out []FacetCount
	err := r.facetSelect(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				fc FacetCount
				n  uint64
			)
			if err := rows.Scan(&fc.Value, &n); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			fc.Count = int(n)
			out = append(out, fc)
		}
		return rows.Err()
	}, query, args...)
	return out, err
}

func (r *CHRepo) facetSelect(ctx context.Context, scan func(driver.Rows) error, query string, args ...any) error {
	qCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	qCtx = r.ch.WithQuerySettings(qCtx, map[string]any{"max_execution_time": 12})
	return r.ch.Select(qCtx, scan, query, args...)
}
