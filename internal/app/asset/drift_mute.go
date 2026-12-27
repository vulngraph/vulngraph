package asset

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// DriftMute hides matching changes from the Drift view, and from nothing
// else: findings, scores, alerts and the estate overview never read it. The
// view still counts what a mute hides, so a hidden change is never a silently
// dropped one.
//
// Every field but AssetType is optional, "" matching any value. NamePattern
// is matched against the asset's name (its id when it has none) with
// PatternMatches. A mute with no Kind hides every kind but a new exposure: an
// asset becoming internet-reachable is hidden only by a mute that names
// new_exposure itself.
type DriftMute struct {
	ID          string
	Kind        DriftKind
	AssetType   string
	Provider    string
	AccountID   string
	Region      string
	NamePattern string
	Reason      string
	CreatedBy   string
	CreatedAt   time.Time
	// ExpiresAt, when set, is when the mute stops hiding anything.
	ExpiresAt *time.Time
}

// The drift mute sentinels: no rule with that id, a rule that names nothing
// to hide or breaks a bound, and a full rule list (MaxDriftMutes). They sit
// here rather than in domain.go, which is at its length ceiling.
var (
	ErrDriftMuteNotFound = errors.New("asset: drift mute not found")
	ErrDriftMuteInvalid  = errors.New("asset: invalid drift mute")
	ErrDriftMuteLimit    = errors.New("asset: too many drift mutes")
)

// Drift mute bounds.
const (
	MaxDriftMutes           = 200
	maxDriftMutePatternLen  = 256
	maxDriftMuteReasonRunes = 500
	maxDriftMuteFieldLen    = 256
	maxDriftMuteLifetime    = 365 * 24 * time.Hour
)

// Active reports whether the mute hides anything at now.
func (m DriftMute) Active(now time.Time) bool {
	return m.ExpiresAt == nil || now.Before(*m.ExpiresAt)
}

// Matches reports whether the mute hides the event, expiry aside.
func (m DriftMute) Matches(e DriftEvent) bool {
	switch {
	case m.Kind == "" && e.Kind == DriftKindNewExposure:
		return false
	case m.Kind != "" && m.Kind != e.Kind,
		m.AssetType != e.AssetType,
		m.Provider != "" && m.Provider != e.Provider,
		m.AccountID != "" && m.AccountID != e.AccountID,
		m.Region != "" && m.Region != e.Region:
		return false
	}
	return m.NamePattern == "" || PatternMatches(m.NamePattern, driftDisplayName(e))
}

// Validate checks a mute about to be stored, at now. A pattern of nothing
// but wildcards is stored as no pattern: it matches every name.
func (m *DriftMute) Validate(now time.Time) error {
	m.AssetType = strings.TrimSpace(m.AssetType)
	m.NamePattern = strings.TrimSpace(m.NamePattern)
	m.Reason = strings.TrimSpace(m.Reason)
	if strings.Trim(m.NamePattern, namePatternWild) == "" {
		m.NamePattern = ""
	}
	if _, ok := ParseDriftKind(string(m.Kind)); !ok {
		return fmt.Errorf("%w: kind must be new_asset, new_exposure, removed_exposure or changed", ErrDriftMuteInvalid)
	}
	switch {
	case m.AssetType == "":
		return fmt.Errorf("%w: asset_type is required", ErrDriftMuteInvalid)
	case len(m.NamePattern) > maxDriftMutePatternLen:
		return fmt.Errorf("%w: name_pattern is longer than %d characters", ErrDriftMuteInvalid, maxDriftMutePatternLen)
	case len([]rune(m.Reason)) > maxDriftMuteReasonRunes:
		return fmt.Errorf("%w: reason is longer than %d characters", ErrDriftMuteInvalid, maxDriftMuteReasonRunes)
	case len(m.AssetType) > maxDriftMuteFieldLen || len(m.Provider) > maxDriftMuteFieldLen ||
		len(m.AccountID) > maxDriftMuteFieldLen || len(m.Region) > maxDriftMuteFieldLen:
		return fmt.Errorf("%w: a field is longer than %d characters", ErrDriftMuteInvalid, maxDriftMuteFieldLen)
	}
	if m.ExpiresAt != nil {
		if !m.ExpiresAt.After(now) {
			return fmt.Errorf("%w: expires_at must be in the future", ErrDriftMuteInvalid)
		}
		if m.ExpiresAt.After(now.Add(maxDriftMuteLifetime)) {
			return fmt.Errorf("%w: expires_at must be within 365 days", ErrDriftMuteInvalid)
		}
	}
	return nil
}
