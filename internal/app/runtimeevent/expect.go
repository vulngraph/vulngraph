package runtimeevent

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/vulngraph/vulngraph/internal/app/asset"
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
	// MaxMarksPerAsset caps the marks stored on one asset, whoever sets them.
	MaxMarksPerAsset = 200
	// ProposalRetention is how long an expired, unconfirmed proposal is kept
	// before the next write on its asset deletes it. Expired confirmed marks are
	// kept: they are the record that a person once judged the rule expected.
	ProposalRetention = 30 * 24 * time.Hour
	maxAssetIDBytes   = 512
	maxAuditSetBy     = 200
)

// Audit vocabulary for expected marks: one row per set, confirm and clear.
const (
	AuditActionExpectedSet     = "runtime_events.expected_set"
	AuditActionExpectedConfirm = "runtime_events.expected_confirm"
	AuditActionExpectedClear   = "runtime_events.expected_clear"
	AuditTargetAsset           = "asset"
)

var (
	ErrExpectationNotFound = errors.New("runtimeevent: no expected mark for that rule")
	ErrInvalidSource       = errors.New("runtimeevent: source must be falco, tetragon, sysdig, guardduty or vulngraph_drift")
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
	// ErrInvalidRevision: a confirm or clear without the revision of the mark the person read.
	ErrInvalidRevision = errors.New("runtimeevent: revision must be the revision of the mark as read")
	// ErrStaleRevision: the mark was replaced after the person read it.
	ErrStaleRevision = errors.New("runtimeevent: the mark changed since it was read")
	// ErrTooManyMarks: the asset already holds MaxMarksPerAsset other marks.
	ErrTooManyMarks = errors.New("runtimeevent: this asset already holds the maximum number of expected marks")
	// ErrRuleNotObserved: an agent proposed a mark for a rule with no events on the asset in the read window.
	ErrRuleNotObserved = errors.New("runtimeevent: a suggestion can only name a rule that has events on this asset in the last 7 days")
	// ErrPodHasOwner: an agent tried to mark a pod that belongs to a workload.
	ErrPodHasOwner = errors.New("runtimeevent: mark the pod's workload, not the pod")
)

// PodOwnerError is ErrPodHasOwner naming the workload to mark instead.
type PodOwnerError struct{ Owner string }

func (e *PodOwnerError) Error() string {
	return fmt.Sprintf("%s: this pod belongs to %s; mark that workload instead", ErrPodHasOwner.Error(), e.Owner)
}

func (e *PodOwnerError) Unwrap() error { return ErrPodHasOwner }

// Expectation is a person's judgement that one rule on one workload is
// expected. It never hides an event or moves a score. A lapsed mark is not
// expected.
type Expectation struct {
	AssetID string
	// Revision changes on every write to the mark.
	Revision    string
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

// MarkKey names one stored mark as a person read it: the revision makes a
// confirm or clear refuse a mark that was replaced since.
type MarkKey struct {
	AssetID, Source, Rule, Revision string
}

// RuleKey is the (source, rule) a mark is about.
type RuleKey struct{ Source, Rule string }

// normalize trims and validates the key a confirm or clear names.
func (k MarkKey) normalize() (MarkKey, error) {
	var err error
	if k.AssetID, err = normalizeAssetID(k.AssetID); err != nil {
		return k, err
	}
	if err := normalizeKey(k.Source, k.Rule); err != nil {
		return k, err
	}
	if _, err := uuid.Parse(k.Revision); err != nil || len(k.Revision) != 36 {
		return k, ErrInvalidRevision
	}
	k.Revision = strings.ToLower(k.Revision)
	return k, nil
}

// normalizeAssetID trims an asset id and refuses one no asset can have, as
// asset.ErrNotFound, before it reaches storage.
func normalizeAssetID(id string) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" || len(id) > maxAssetIDBytes || !validText(id) {
		return "", asset.ErrNotFound
	}
	return id, nil
}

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
func ValidSource(source string) bool {
	return source == SourceDrift || slices.Contains(Sources, source)
}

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
	var err error
	if in.AssetID, err = normalizeAssetID(in.AssetID); err != nil {
		return in, err
	}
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
