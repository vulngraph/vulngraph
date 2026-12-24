package asset

import (
	"context"
	"fmt"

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
	if out.Owners, out.OwnersTruncated, err = l.repo.OwnerFacets(ctx, l.ownerKeys); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset facets: owners unreadable")
	} else {
		out.OwnersKnown = true
	}
	if out.AccountNames, err = l.repo.AccountNames(ctx); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("asset facets: account names unreadable")
	}
	return out, nil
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
