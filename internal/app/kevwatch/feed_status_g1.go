package kevwatch

import (
	"context"
	"fmt"
	"time"
)

// RefreshStatus is the latest KEV refresh and its last successful completion.
type RefreshStatus struct {
	Known       bool
	Reason      string
	RefreshedAt *time.Time
}

type refreshStatusStore interface {
	ReadRefreshStatus(context.Context) (RefreshStatus, error)
	BeginRefresh(context.Context, time.Time) error
	FinishRefresh(context.Context, time.Time, bool) error
}

// WithFeedEnabled sets the configured feed switch for serving its status.
func (s *Service) WithFeedEnabled(enabled bool) *Service {
	s.feedConfigured, s.feedEnabled = true, enabled
	return s
}

// FeedStatus returns unknown rather than an empty feed on a failed refresh.
func (s *Service) FeedStatus(ctx context.Context) RefreshStatus {
	if !s.feedConfigured {
		return RefreshStatus{Reason: "kev_state_not_wired"}
	}
	if !s.feedEnabled {
		return RefreshStatus{Reason: "kev_feed_disabled"}
	}
	store, ok := s.repo.(refreshStatusStore)
	if !ok {
		return RefreshStatus{Reason: "kev_state_not_wired"}
	}
	state, err := store.ReadRefreshStatus(ctx)
	if err != nil {
		return RefreshStatus{Reason: "kev_state_unread"}
	}
	if state.Known && (state.RefreshedAt == nil || time.Since(*state.RefreshedAt) > 48*time.Hour) {
		state.Known, state.Reason = false, "kev_refresh_stale"
	}
	return state
}

// KEVKnown describes finding coverage using the same persisted refresh state.
// A completed refresh does not prove findings created later were checked.
func (s *Service) KEVKnown(ctx context.Context) (bool, string, *time.Time) {
	status := s.FeedStatus(ctx)
	if status.Known {
		return false, "kev_coverage_unmeasured", status.RefreshedAt
	}
	return false, status.Reason, status.RefreshedAt
}

// BeginFeedRefresh marks a refresh as incomplete until FinishFeedRefresh.
func (s *Service) BeginFeedRefresh(ctx context.Context, started time.Time) error {
	store, ok := s.repo.(refreshStatusStore)
	if !ok {
		return fmt.Errorf("BeginFeedRefresh: status store not wired")
	}
	if err := store.BeginRefresh(ctx, started); err != nil {
		return fmt.Errorf("BeginFeedRefresh: %w", err)
	}
	return nil
}

// FinishFeedRefresh records the result of the same refresh.
func (s *Service) FinishFeedRefresh(ctx context.Context, started time.Time, known bool) error {
	store, ok := s.repo.(refreshStatusStore)
	if !ok {
		return fmt.Errorf("FinishFeedRefresh: status store not wired")
	}
	if err := store.FinishRefresh(ctx, started, known); err != nil {
		return fmt.Errorf("FinishFeedRefresh: %w", err)
	}
	return nil
}
