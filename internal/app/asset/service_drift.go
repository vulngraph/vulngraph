package asset

import (
	"context"
	"fmt"
	"time"
)

// DriftWindowReader reads a whole drift window. *DriftSource implements it.
type DriftWindowReader interface {
	Window(ctx context.Context, since time.Duration) (DriftWindow, error)
}

// DriftMuteStore stores the Drift view's mute rules. CreateDriftMute refuses
// with ErrDriftMuteLimit once maxActive unexpired rules exist.
type DriftMuteStore interface {
	ListDriftMutes(ctx context.Context) ([]DriftMute, error)
	CreateDriftMute(ctx context.Context, m DriftMute, maxActive int) (DriftMute, error)
	DeleteDriftMute(ctx context.Context, id string) error
}

// DriftViewService serves the Drift view (grouped and filtered changes with
// exact counts) and its mute rules. The REST handler and the MCP tools share
// it, so both report the same numbers.
type DriftViewService struct {
	window DriftWindowReader
	mutes  DriftMuteStore
	now    func() time.Time
}

// NewDriftViewService constructs a DriftViewService.
func NewDriftViewService(window DriftWindowReader, mutes DriftMuteStore) *DriftViewService {
	return &DriftViewService{window: window, mutes: mutes, now: time.Now}
}

// View reads the window and builds the view the query asks for. A mute list
// that cannot be read fails the view: built without it, the view would say
// nothing is hidden while mutes exist.
func (s *DriftViewService) View(ctx context.Context, q DriftViewQuery) (DriftView, error) {
	w, err := s.window.Window(ctx, q.Since)
	if err != nil {
		return DriftView{}, fmt.Errorf("DriftView: %w", err)
	}
	mutes, err := s.mutes.ListDriftMutes(ctx)
	if err != nil {
		return DriftView{}, fmt.Errorf("DriftView mutes: %w", err)
	}
	return buildDriftView(w, mutes, q, s.now()), nil
}

// DriftMutePreview is how many of a window's changes a mute would hide.
type DriftMutePreview struct {
	Since    time.Duration
	Complete bool
	Matches  int
}

// PreviewMute counts the window's changes a mute would hide, other mutes and
// filters aside, so a person sees what a rule covers before making it.
// inScope, when set, counts only the changes of the accounts it admits.
func (s *DriftViewService) PreviewMute(ctx context.Context, since time.Duration, m DriftMute, inScope func(string) bool) (DriftMutePreview, error) {
	if err := m.ValidateScope(); err != nil {
		return DriftMutePreview{}, err
	}
	w, err := s.window.Window(ctx, since)
	if err != nil {
		return DriftMutePreview{}, fmt.Errorf("PreviewDriftMute: %w", err)
	}
	p := DriftMutePreview{Since: w.Since, Complete: w.Complete}
	for _, e := range w.Events {
		if (inScope == nil || inScope(e.AccountID)) && m.Matches(e) {
			p.Matches++
		}
	}
	return p, nil
}

// Mutes lists every mute rule, expired ones included, newest first.
func (s *DriftViewService) Mutes(ctx context.Context) ([]DriftMute, error) {
	ms, err := s.mutes.ListDriftMutes(ctx)
	if err != nil {
		return nil, fmt.Errorf("DriftMutes: %w", err)
	}
	return ms, nil
}

// Expired reports whether a mute no longer hides anything.
func (s *DriftViewService) Expired(m DriftMute) bool { return !m.Active(s.now()) }

// CreateMute validates and stores a mute rule. by is the person who made it,
// taken from the session, never the request. A rule without an expiry
// expires after DefaultDriftMuteLifetime; a rule of new exposures needs
// confirmExposure.
func (s *DriftViewService) CreateMute(ctx context.Context, m DriftMute, by string, confirmExposure bool) (DriftMute, error) {
	now := s.now()
	if m.ExpiresAt.IsZero() {
		m.ExpiresAt = now.Add(DefaultDriftMuteLifetime)
	}
	if err := m.Validate(now, confirmExposure); err != nil {
		return DriftMute{}, err
	}
	m.ID, m.CreatedBy = "", by
	created, err := s.mutes.CreateDriftMute(ctx, m, MaxDriftMutes)
	if err != nil {
		return DriftMute{}, fmt.Errorf("CreateDriftMute: %w", err)
	}
	return created, nil
}

// DeleteMute removes a mute rule; ErrDriftMuteNotFound when none has the id.
func (s *DriftViewService) DeleteMute(ctx context.Context, id string) error {
	if err := s.mutes.DeleteDriftMute(ctx, id); err != nil {
		return fmt.Errorf("DeleteDriftMute: %w", err)
	}
	return nil
}
