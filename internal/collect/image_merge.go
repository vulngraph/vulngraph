package collect

import (
	"maps"
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// MergeImageAssets collapses the container_image rows of one sweep that share
// an id into one. A row replaces the stored row whole, so when a registry
// listing and a running workload both see a digest, whichever row is written
// last would erase the other's facts: an ECS task's row would turn an image
// that is in ECR into one with no registry verdict and no push time.
//
// The merged row is built from the row that knows most about the registry
// (registryRank); provider, region, account and name break ties, so the result
// never depends on collection order. Metadata keys and tags it lacks are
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

// registryRank orders rows by what they know about the registry: a listing
// that returned the digest, then one that proved it absent, then none.
func registryRank(a asset.Asset) int {
	switch a.Metadata[asset.MetaInRegistry] {
	case "true":
		return 0
	case "false":
		return 1
	}
	return 2
}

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
	return a.Name < b.Name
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
