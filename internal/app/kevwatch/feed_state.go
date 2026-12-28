package kevwatch

import (
	"context"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// Why a finding's KEV flag is not a measurement (kev_unknown_reason).
const (
	// KEVFeedDisabled: INTEL_KEV_DISABLED or OFFLINE_MODE switched the
	// catalog off, so no finding is ever flagged.
	KEVFeedDisabled = "kev_feed_disabled"
	// KEVCatalogNotFetched: the feed is on, but no catalog has been recorded
	// yet (the first refresh has not run, or has only failed).
	KEVCatalogNotFetched = "kev_catalog_not_fetched"
	// KEVStateUnread: whether a catalog was recorded could not be read.
	KEVStateUnread = "kev_state_unread"
	// KEVCoverageUnmeasured: a recorded catalog does not prove later findings were checked.
	KEVCoverageUnmeasured = "kev_coverage_unmeasured"
)

// CatalogChecker says whether a catalog was ever recorded. *PGRepo implements it.
type CatalogChecker interface {
	HasCatalog(ctx context.Context) (bool, error)
}

// FeedState reads the catalog state. A recorded catalog does not establish
// coverage of findings added after its last sweep.
type FeedState struct {
	enabled bool
	catalog CatalogChecker
}

// NewFeedState reads the catalog's state from c; enabled is the feed switch
// (jobs.Feeds.KEV), which serve reads from the same environment as the worker.
func NewFeedState(enabled bool, c CatalogChecker) *FeedState {
	return &FeedState{enabled: enabled, catalog: c}
}

// KEVKnown reports the reason the catalog or finding coverage is unknown.
func (s *FeedState) KEVKnown(ctx context.Context) (known bool, reason string) {
	if s == nil || s.catalog == nil {
		return false, KEVStateUnread
	}
	if !s.enabled {
		return false, KEVFeedDisabled
	}
	ok, err := s.catalog.HasCatalog(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("kevwatch: catalog state unread; KEV flags reported unknown")
		return false, KEVStateUnread
	}
	if !ok {
		return false, KEVCatalogNotFetched
	}
	return false, KEVCoverageUnmeasured
}
