package collect

import (
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// MergeImageAssets collapses the container_image rows of one sweep that share
// an id into one. A row replaces the stored row whole, so when a registry
// listing and a running workload both see a digest, whichever row is written
// last would erase the other's facts: an ECS task's row would turn an image
// that is in ECR into one with no registry verdict and no push time.
//
// The merged row is built from a row a registry listing returned, if any
// (registryRank), with a total tie-break (imageRowLess), so the result never
// depends on collection order. Rows written by other connectors or earlier
// sweeps are asset.Service's to carry forward, not this sweep's. Metadata keys and tags it lacks are
// filled from the other rows in the same order. Other asset types pass through
// untouched, and the merged row takes the first row's position.
func MergeImageAssets(assets []asset.Asset) []asset.Asset {
	groups := map[string][]int{}
	for i, a := range assets {
		if a.Type == "container_image" {
			groups[a.ID] = append(groups[a.ID], i)
		}
	}
	drop := map[int]bool{}
	for _, idx := range groups {
		if len(idx) < 2 {
			continue
		}
		rows := make([]asset.Asset, len(idx))
		for k, i := range idx {
			rows[k] = assets[i]
		}
		sort.SliceStable(rows, func(i, j int) bool { return imageRowLess(rows[i], rows[j]) })
		assets[idx[0]] = mergeImageRows(rows)
		for _, i := range idx[1:] {
			drop[i] = true
		}
	}
	if len(drop) == 0 {
		return assets
	}
	out := make([]asset.Asset, 0, len(assets)-len(drop))
	for i, a := range assets {
		if !drop[i] {
			out = append(out, a)
		}
	}
	return out
}

// registryRank puts a row a registry listing returned before any other.
func registryRank(a asset.Asset) int {
	if a.Metadata[asset.MetaInRegistry] == "true" {
		return 0
	}
	return 1
}

// imageRowLess is a total order: rows that tie on every named field are
// ordered by their metadata and tags, so no two distinct rows compare equal
// and the merge never depends on the order they were collected in.
func imageRowLess(a, b asset.Asset) bool {
	if ra, rb := registryRank(a), registryRank(b); ra != rb {
		return ra < rb
	}
	if a.Provider != b.Provider {
		return a.Provider < b.Provider
	}
	if a.Region != b.Region {
		return a.Region < b.Region
	}
	if a.AccountID != b.AccountID {
		return a.AccountID < b.AccountID
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	if ma, mb := canonicalMap(a.Metadata), canonicalMap(b.Metadata); ma != mb {
		return ma < mb
	}
	if ta, tb := canonicalMap(a.Tags), canonicalMap(b.Tags); ta != tb {
		return ta < tb
	}
	if !a.LastSeen.Equal(b.LastSeen) {
		return a.LastSeen.Before(b.LastSeen)
	}
	return a.DiscoveredAt.Before(b.DiscoveredAt)
}

// canonicalMap serializes m with its keys sorted, so equal maps give equal
// strings whatever their iteration order.
func canonicalMap(m map[string]string) string {
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(m)) {
		b.WriteString(k)
		b.WriteByte(0)
		b.WriteString(m[k])
		b.WriteByte(0)
	}
	return b.String()
}

// mergeImageRows folds ordered rows into the first.
func mergeImageRows(rows []asset.Asset) asset.Asset {
	out := rows[0]
	out.Metadata = maps.Clone(out.Metadata)
	if out.Metadata == nil {
		out.Metadata = map[string]string{}
	}
	out.Tags = maps.Clone(out.Tags)
	for _, r := range rows[1:] {
		for k, v := range r.Metadata {
			if _, ok := out.Metadata[k]; !ok {
				out.Metadata[k] = v
			}
		}
		for k, v := range r.Tags {
			if out.Tags == nil {
				out.Tags = map[string]string{}
			}
			if _, ok := out.Tags[k]; !ok {
				out.Tags[k] = v
			}
		}
		if !r.DiscoveredAt.IsZero() && (out.DiscoveredAt.IsZero() || r.DiscoveredAt.Before(out.DiscoveredAt)) {
			out.DiscoveredAt = r.DiscoveredAt
		}
		if r.LastSeen.After(out.LastSeen) {
			out.LastSeen = r.LastSeen
		}
	}
	return out
}
