package intel

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// CTScanState is the most recent scan attempt, stored for readers in other processes.
type CTScanState struct {
	StartedAt   time.Time
	CompletedAt time.Time
	Known       bool
	Reason      string
	Domains     []string
}

type ctScanStore interface {
	GetCTScanState(context.Context) (CTScanState, error)
	PutCTScanState(context.Context, CTScanState) error
}

// WithScanEnabled sets the configured monitor switch for readers.
func (s *Service) WithScanEnabled(enabled bool) *Service {
	s.scanEnabled, s.scanConfigured = enabled, true
	return s
}

// ScanStatus reports whether the latest completed scan covered the current domain set.
func (s *Service) ScanStatus(ctx context.Context, domains []MonitoredDomain) (bool, string) {
	if !s.scanConfigured {
		return false, "scan_state_not_wired"
	}
	if !s.scanEnabled {
		return false, "scan_disabled"
	}
	store, ok := s.pg.(ctScanStore)
	if !ok {
		return false, "scan_state_not_wired"
	}
	state, err := store.GetCTScanState(ctx)
	if err != nil {
		return false, "scan_state_unread"
	}
	if !state.Known {
		if state.Reason == "" {
			return false, "scan_not_run"
		}
		return false, state.Reason
	}
	if state.CompletedAt.IsZero() || time.Since(state.CompletedAt) > 24*time.Hour {
		return false, "scan_stale"
	}
	names := domainNames(domains)
	slices.Sort(names)
	slices.Sort(state.Domains)
	if !slices.Equal(names, state.Domains) {
		return false, "scan_domains_changed"
	}
	return true, ""
}

func domainNames(domains []MonitoredDomain) []string {
	names := make([]string, len(domains))
	for i, d := range domains {
		names[i] = d.Domain
	}
	return names
}

func putScanState(ctx context.Context, store ctScanStore, state CTScanState) error {
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := store.PutCTScanState(wctx, state); err != nil {
		return fmt.Errorf("put scan state: %w", err)
	}
	return nil
}
