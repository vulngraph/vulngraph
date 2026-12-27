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

// DriftMuteStore stores the Drift view's mute rules.
type DriftMuteStore interface {
	ListDriftMutes(ctx context.Context) ([]DriftMute, error)
	CountDriftMutes(ctx context.Context) (int, error)
	CreateDriftMute(ctx context.Context, m DriftMute) (DriftMute, error)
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
// taken from the session, never the request.
func (s *DriftViewService) CreateMute(ctx context.Context, m DriftMute, by string) (DriftMute, error) {
	if err := m.Validate(s.now()); err != nil {
		return DriftMute{}, err
	}
	n, err := s.mutes.CountDriftMutes(ctx)
	if err != nil {
		return DriftMute{}, fmt.Errorf("CreateDriftMute count: %w", err)
	}
	if n >= MaxDriftMutes {
		return DriftMute{}, fmt.Errorf("%w: at most %d", ErrDriftMuteLimit, MaxDriftMutes)
	}
	m.ID, m.CreatedBy = "", by
	created, err := s.mutes.CreateDriftMute(ctx, m)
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
