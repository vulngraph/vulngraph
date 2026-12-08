package runtimeevent

import (
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/vulngraph/vulngraph/internal/app/suppress"
)

// Who set an expected mark, and whether a person has vouched for it.
const (
	AuthorPerson = "person"
	AuthorAgent  = "agent"

	StatusConfirmed = "confirmed"
	StatusProposed  = "proposed"
)

// Limits on an expected mark.
const (
	MaxReasonRunes = 500
	// MaxExpiry and AgentMaxExpiry are the suppression caps: a mark is the same
	// kind of recorded judgement and lapses on the same schedule.
	MaxExpiry      = suppress.MaxExpiry
	AgentMaxExpiry = suppress.AgentMaxExpiry
	// maxExpiryGrace absorbs a date picker's day granularity and the client's
	// timezone, as for suppressions.
	maxExpiryGrace = 24 * time.Hour
)

// Audit vocabulary for expected marks: one row per set, confirm and clear.
const (
	AuditActionExpectedSet     = "runtime_events.expected_set"
	AuditActionExpectedConfirm = "runtime_events.expected_confirm"
	AuditActionExpectedClear   = "runtime_events.expected_clear"
	AuditTargetAsset           = "asset"
)

var (
	ErrProposalChanged     = errors.New("runtimeevent: proposal changed since review")
	ErrExpectationNotFound = errors.New("runtimeevent: no expected mark for that rule")
	ErrInvalidSource       = errors.New("runtimeevent: source must be falco or tetragon")
	ErrInvalidRule         = errors.New("runtimeevent: rule must be 1 to 200 bytes of valid text")
	ErrInvalidReason       = errors.New("runtimeevent: reason must be 1 to 500 characters of valid text")
	ErrExpiryMissing       = errors.New("runtimeevent: expires_at is required")
	ErrExpiryInPast        = errors.New("runtimeevent: expires_at must be in the future")
	ErrExpiryTooFar        = errors.New("runtimeevent: expires_at exceeds the maximum lifetime of an expected mark")
	// ErrAgentExpiryTooFar: a mark from a caller that may be an agent asked for
	// an expiry past AgentMaxExpiry.
	ErrAgentExpiryTooFar = errors.New("runtimeevent: an expected mark from an API key or agent may last at most 30 days")
	// ErrNeedsPerson: an API key tried to confirm or clear a mark.
	ErrNeedsPerson = errors.New("runtimeevent: an expected mark can only be confirmed or cleared from a signed-in session")
	// ErrConfirmedMarkExists: a caller that may be an agent tried to replace a
	// person's confirmed mark that has not lapsed.
	ErrConfirmedMarkExists = errors.New("runtimeevent: a person already marked this rule expected")
)

// Expectation is a person's judgement that one rule on one workload is
// expected. It never hides an event or moves a score. A lapsed mark is not
// expected.
type Expectation struct {
	AssetID     string
	Source      string
	Rule        string
	Reason      string
	SetBy       string
	AuthorKind  string
	Status      string
	SetAt       time.Time
	ExpiresAt   time.Time
	ConfirmedBy string
	ConfirmedAt time.Time
	// Lapsed is set by the reader at read time: ExpiresAt has passed.
	Lapsed bool
}

// Counts reports whether the mark makes its rule expected: confirmed by a
// person and not lapsed. A proposed mark is a suggestion only.
func (e Expectation) Counts() bool { return e.Status == StatusConfirmed && !e.Lapsed }

// NewExpectation is a request to mark a rule expected. Agent is true for a
// caller known to be an agent (the MCP tool); the service also treats any
// request on an API key as an agent's.
type NewExpectation struct {
	AssetID   string
	Source    string
	Rule      string
	Reason    string
	SetBy     string
	ExpiresAt time.Time
	Agent     bool
}

func validText(s string) bool { return utf8.ValidString(s) && !strings.ContainsRune(s, 0) }

// ValidSource reports whether source names a sensor.
func ValidSource(source string) bool { return source == SourceFalco || source == SourceTetragon }

// normalizeKey validates the (source, rule) pair every expected-mark request
// names.
func normalizeKey(source, rule string) error {
	switch {
	case !ValidSource(source):
		return ErrInvalidSource
	case rule == "" || len(rule) > maxRule || !validText(rule):
		return ErrInvalidRule
	}
	return nil
}

// normalize trims and validates a request. The returned request carries the
// trimmed reason.
func (in NewExpectation) normalize() (NewExpectation, error) {
	in.AssetID = strings.TrimSpace(in.AssetID)
	in.Reason = strings.TrimSpace(in.Reason)
	if err := normalizeKey(in.Source, in.Rule); err != nil {
		return in, err
	}
	if in.Reason == "" || !validText(in.Reason) || utf8.RuneCountInString(in.Reason) > MaxReasonRunes {
		return in, ErrInvalidReason
	}
	return in, nil
}

// validateExpiry checks a requested expiry against now: required, in the
// future, and no further out than MaxExpiry, or AgentMaxExpiry for an agent.
func validateExpiry(now, expiresAt time.Time, agent bool) error {
	switch {
	case expiresAt.IsZero():
		return ErrExpiryMissing
	case !expiresAt.After(now):
		return ErrExpiryInPast
	case expiresAt.After(now.Add(MaxExpiry + maxExpiryGrace)):
		return ErrExpiryTooFar
	case agent && expiresAt.After(now.Add(AgentMaxExpiry+maxExpiryGrace)):
		return ErrAgentExpiryTooFar
	}
	return nil
}

// activeDays is how many distinct UTC days the hour starts fall on.
func activeDays(hours []time.Time) int {
	days := make(map[time.Time]struct{}, len(hours))
	for _, h := range hours {
		days[h.UTC().Truncate(24*time.Hour)] = struct{}{}
	}
	return len(days)
}
