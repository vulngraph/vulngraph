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
// Every field but AssetType is optional, "" matching any value. At most one
// of three name fields is set: Name hides that exact name (a group of one's
// mute); NameMask hides the names whose NameMask is that mask (a row's mute:
// the row's names and their generated siblings, never a name that differs in
// letters); NameGlob is a glob a person typed ("*" is any run), the only
// field matched as one. A mute with no Kind hides every kind but a new exposure: an asset
// becoming internet-reachable is hidden only by a mute that names
// new_exposure, for one account, confirmed by the person who made it. Every
// mute expires.
type DriftMute struct {
	ID        string
	Kind      DriftKind
	AssetType string
	Provider  string
	AccountID string
	Region    string
	Name      string
	NameMask  string
	NameGlob  string
	Reason    string
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// The drift mute sentinels: no rule with that id, a rule that names nothing
// to hide or breaks a bound, a full rule list (MaxDriftMutes), and a rule
// hiding new exposures without its explicit confirmation. They sit here
// rather than in domain.go, which is at its length ceiling.
var (
	ErrDriftMuteNotFound    = errors.New("asset: drift mute not found")
	ErrDriftMuteInvalid     = errors.New("asset: invalid drift mute")
	ErrDriftMuteLimit       = errors.New("asset: too many drift mutes")
	ErrDriftMuteUnconfirmed = errors.New("asset: hiding new exposures needs confirm_exposure")
)

// Drift mute bounds. A mute without an expiry gets DefaultDriftMuteLifetime.
const (
	MaxDriftMutes            = 200
	DefaultDriftMuteLifetime = 30 * 24 * time.Hour
	MaxDriftMuteLifetime     = 365 * 24 * time.Hour
	maxDriftMutePatternLen   = 256
	maxDriftMuteReasonRunes  = 500
	maxDriftMuteFieldLen     = 256
)

// Active reports whether the mute hides anything at now.
func (m DriftMute) Active(now time.Time) bool { return now.Before(m.ExpiresAt) }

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
	name := driftDisplayName(e)
	switch {
	case m.Name != "":
		return name == m.Name
	case m.NameMask != "":
		return NameMask(name) == m.NameMask
	case m.NameGlob != "":
		return GlobMatches(m.NameGlob, name)
	}
	return true
}

// ValidateScope trims a mute's fields and checks what it would hide.
func (m *DriftMute) ValidateScope() error {
	for _, f := range []*string{&m.AssetType, &m.Provider, &m.AccountID, &m.Region, &m.Name, &m.NameMask, &m.NameGlob, &m.Reason} {
		*f = strings.TrimSpace(*f)
	}
	if _, ok := ParseDriftKind(string(m.Kind)); !ok {
		return fmt.Errorf("%w: kind must be new_asset, new_exposure, removed_exposure or changed", ErrDriftMuteInvalid)
	}
	switch {
	case m.AssetType == "":
		return fmt.Errorf("%w: asset_type is required", ErrDriftMuteInvalid)
	case countSet(m.Name, m.NameMask, m.NameGlob) > 1:
		return fmt.Errorf("%w: set at most one of name, name_mask and name_glob", ErrDriftMuteInvalid)
	case m.NameGlob != "" && strings.Trim(m.NameGlob, "*"+nameSeparators) == "":
		return fmt.Errorf("%w: name_glob names nothing; leave it empty to hide every name", ErrDriftMuteInvalid)
	case m.Kind == DriftKindNewExposure && m.AccountID == "":
		return fmt.Errorf("%w: a mute of new exposures must name its account", ErrDriftMuteInvalid)
	case len(m.Name) > maxDriftMutePatternLen || len(m.NameMask) > maxDriftMutePatternLen || len(m.NameGlob) > maxDriftMutePatternLen:
		return fmt.Errorf("%w: a name field is longer than %d characters", ErrDriftMuteInvalid, maxDriftMutePatternLen)
	case len([]rune(m.Reason)) > maxDriftMuteReasonRunes:
		return fmt.Errorf("%w: reason is longer than %d characters", ErrDriftMuteInvalid, maxDriftMuteReasonRunes)
	case len(m.AssetType) > maxDriftMuteFieldLen || len(m.Provider) > maxDriftMuteFieldLen ||
		len(m.AccountID) > maxDriftMuteFieldLen || len(m.Region) > maxDriftMuteFieldLen:
		return fmt.Errorf("%w: a field is longer than %d characters", ErrDriftMuteInvalid, maxDriftMuteFieldLen)
	}
	return nil
}

// Validate checks a mute about to be stored, at now: its scope, an expiry
// in the future within MaxDriftMuteLifetime, and, for a mute of new
// exposures, the explicit confirmation.
func (m *DriftMute) Validate(now time.Time, confirmExposure bool) error {
	if err := m.ValidateScope(); err != nil {
		return err
	}
	switch {
	case !m.ExpiresAt.After(now):
		return fmt.Errorf("%w: expires_at must be in the future", ErrDriftMuteInvalid)
	case m.ExpiresAt.After(now.Add(MaxDriftMuteLifetime)):
		return fmt.Errorf("%w: expires_at must be within 365 days", ErrDriftMuteInvalid)
	case m.Kind == DriftKindNewExposure && !confirmExposure:
		return ErrDriftMuteUnconfirmed
	}
	return nil
}

func countSet(vs ...string) int {
	n := 0
	for _, v := range vs {
		if v != "" {
			n++
		}
	}
	return n
}
