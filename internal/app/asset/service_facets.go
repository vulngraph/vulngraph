package asset

import (
	"context"
	"fmt"
	"sort"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// Facets are the counts beside the Assets page's filter chips, estate-wide.
// The dimension counts are required; the tag keys, the tag owners and the
// account names each say whether they were read, so an unread list shows as
// unknown rather than as "no tags".
type Facets struct {
	FacetDims
	TagKeys          []FacetCount
	TagKeysKnown     bool
	TagKeysTruncated bool
	Owners           []FacetCount
	OwnersKnown      bool
	OwnersTruncated  bool
	AccountNames     map[string]string
}

// Facets reads the filter counts.
func (l *Lister) Facets(ctx context.Context) (Facets, error) {
	dims, err := l.repo.FacetDims(ctx)
	if err != nil {
		return Facets{}, fmt.Errorf("Facets: %w", err)
	}
	out := Facets{FacetDims: dims}
	if out.TagKeys, out.TagKeysTruncated, err = l.repo.TagKeyFacets(ctx); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset facets: tag keys unreadable")
	} else {
		out.TagKeysKnown = true
	}
	if out.Owners, out.OwnersTruncated, err = l.ownerFacets(ctx); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset facets: owners unreadable")
	} else {
		out.OwnersKnown = true
	}
	if out.AccountNames, err = l.repo.AccountNames(ctx); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset facets: account names unreadable")
	}
	return out, nil
}

// ownerFacets counts the owner tags (configured and stored keys) folded into
// their alias groups, most used first. An asset holds one tag owner, so the
// counts of a group's labels add up without counting an asset twice. Owners
// named only by CODEOWNERS or a declaring repository are resolved per asset
// and not counted here; the owner filter still matches them.
func (l *Lister) ownerFacets(ctx context.Context) ([]FacetCount, bool, error) {
	cfg, err := l.svc.OwnerConfig(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("ownerFacets: %w", err)
	}
	raw, truncated, err := l.repo.OwnerFacets(ctx, cfg.Keys(l.ownerKeys))
	if err != nil {
		return nil, false, fmt.Errorf("ownerFacets: %w", err)
	}
	return foldOwnerFacets(raw, cfg.Aliases), truncated, nil
}

// foldOwnerFacets keys every count by its owner's NormalizeOwner form, then
// merges the labels of one alias group under its canonical name, most used
// first, ties by name: by_owner never lists one owner in two forms.
func foldOwnerFacets(raw []FacetCount, aliases OwnerAliases) []FacetCount {
	byTeam := map[string]int{}
	for _, c := range raw {
		byTeam[aliases.Canonical(NormalizeOwner(c.Value))] += c.Count
	}
	out := make([]FacetCount, 0, len(byTeam))
	for team, n := range byTeam {
		out = append(out, FacetCount{Value: team, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// OwnerKeySuggestions are the owner-like tag keys (OwnerLikeTagKey) that
// resolution does not consult yet, with the live assets carrying each, most
// used first, and whether the read was cut at its bound.
func (l *Lister) OwnerKeySuggestions(ctx context.Context) ([]FacetCount, bool, error) {
	cfg, err := l.svc.OwnerConfig(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("OwnerKeySuggestions: %w", err)
	}
	counts, truncated, err := l.repo.OwnerLikeTagKeys(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("OwnerKeySuggestions: %w", err)
	}
	consulted := map[string]bool{}
	for _, k := range cfg.Keys(l.ownerKeys) {
		consulted[k] = true
	}
	out := []FacetCount{}
	for _, c := range counts {
		if !consulted[c.Value] && OwnerLikeTagKey(c.Value) {
			out = append(out, c)
		}
	}
	return out, truncated, nil
}

// TagValues reads the most used values of one tag key, for the tag filter's
// autocomplete.
func (l *Lister) TagValues(ctx context.Context, key string) ([]FacetCount, bool, error) {
	vals, truncated, err := l.repo.TagValueFacets(ctx, key)
	if err != nil {
		return nil, false, fmt.Errorf("TagValues: %w", err)
	}
	return vals, truncated, nil
}
