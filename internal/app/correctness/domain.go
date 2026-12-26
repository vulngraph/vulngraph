// Package correctness is where "Vulngraph's answer is wrong" goes (ADR 114).
// A person or an agent reports a wrong answer about a finding, an asset or an
// edge; an admin confirms it and pins it as a truth case, a probe with an
// expected answer; the claims lane re-runs every truth case after each deploy
// and every 30 minutes, so a fixed answer that goes wrong again is seen.
//
// Nothing here changes a score, a finding, a suppression, a belief or a cloud
// resource (ADR 087). A report is not a verdict, and a truth case only reads.
// Reports and what the probes observe stay in the instance's own Postgres.
package correctness

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Report statuses.
const (
	StatusReported           = "reported"
	StatusVerifying          = "verifying"
	StatusConfirmed          = "confirmed"
	StatusRefuted            = "refuted"
	StatusFixProposed        = "fix_proposed"
	StatusFixedPendingDeploy = "fixed_pending_deploy"
	StatusPassing            = "passing"
)

// ReportStatuses lists every report status, in lifecycle order.
var ReportStatuses = []string{
	StatusReported, StatusVerifying, StatusConfirmed, StatusRefuted, StatusFixProposed, StatusFixedPendingDeploy, StatusPassing,
}

// Subject kinds. An edge's subject id is "<src_id>|<edge_type>|<dst_id>".
const (
	SubjectFinding = "finding"
	SubjectAsset   = "asset"
	SubjectEdge    = "edge"
)

// Who reported something.
const (
	ByPerson = "person"
	ByAgent  = "agent"
)

// Results of one probe run. Unknown is never a pass.
const (
	ResultPass    = "pass"
	ResultFail    = "fail"
	ResultUnknown = "unknown"
)

// Truth case states. pending has never passed (the bug is usually still there
// when it is pinned); regressed passed once and fails now.
const (
	CasePending   = "pending"
	CasePassing   = "passing"
	CaseRegressed = "regressed"
)

// CaseStates lists every truth case state.
var CaseStates = []string{CasePending, CasePassing, CaseRegressed}

// Predicates a truth case compares an observation with.
const (
	PredEquals    = "equals"
	PredNotEquals = "not_equals"
	PredIsUnknown = "is_unknown"
	PredAtLeast   = "at_least"
	PredContains  = "contains"
)

// Predicates lists every predicate.
var Predicates = []string{PredEquals, PredNotEquals, PredIsUnknown, PredAtLeast, PredContains}

// Limits.
const (
	MaxClaimRunes    = 2000
	MaxExpectedRunes = 2000
	MaxEvidenceRunes = 8000
	MaxNoteRunes     = 2000
	MaxLinks         = 10
	MaxLinkBytes     = 2048
	MaxIDBytes       = 512
	MaxFieldBytes    = 256
	// MaxExpectedValueBytes bounds a truth case's expected value as JSON.
	MaxExpectedValueBytes = 1024
	// MaxObservedBytes bounds what a run stores of the observed value.
	MaxObservedBytes = 1024
	// MaxOpenReportsPerReporter bounds what one reporter can put in front of
	// people; MaxOpenReports bounds the queue as a whole. Open is reported or
	// verifying.
	MaxOpenReportsPerReporter = 50
	MaxOpenReports            = 5000
	// MaxTruthCases bounds the cases, and so one re-check run.
	MaxTruthCases = 1000
	// MaxHistory is how many runs a truth case keeps.
	MaxHistory = 20
	// MaxListLimit caps one list call; DefaultListLimit is its default.
	MaxListLimit     = 200
	DefaultListLimit = 50
	// MaxRecheckNow bounds a re-check a caller runs now; each case costs one
	// token of the caller's re-check budget.
	MaxRecheckNow = 10
	// StaleAfterUnknowns is how many unknown runs in a row make a passing case
	// read stale: a pass that is no longer being observed.
	StaleAfterUnknowns = 3
)

// Report is one report that an answer of Vulngraph's is wrong.
type Report struct {
	ID          string
	SubjectKind string
	SubjectID   string
	// Claim is what Vulngraph says; Expected is what the reporter says is true.
	Claim    string
	Expected string
	Evidence string
	Links    []string
	// ReporterKind is ByPerson or ByAgent; Reporter names them (an email, or
	// an agent credential "identity:<id>", "oauth:<grant id>" or "key:<id>").
	ReporterKind    string
	Reporter        string
	ReporterUserID  string
	Status          string
	StatusNote      string
	StatusBy        string
	FixProposalID   string
	Regressions     int
	LastRegressedAt time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// NewReport is a report as a caller files it.
type NewReport struct {
	SubjectKind string
	SubjectID   string
	Claim       string
	Expected    string
	Evidence    string
	Links       []string
}

// TruthCase is a confirmed report's expected answer, re-checked by a probe.
type TruthCase struct {
	ID          string
	ReportID    string
	SubjectKind string
	SubjectID   string
	Probe       string
	Field       string
	Predicate   string
	// Expected is a JSON scalar: a string, a float64, a bool, or nil.
	Expected     any
	State        string
	LastRunAt    time.Time
	LastResult   string
	LastObserved string
	LastDetail   string
	// LastPassAt is the last run that passed, zero when none has.
	LastPassAt time.Time
	History    []Run
	PinnedBy   string
	CreatedAt  time.Time
}

// Stale reports a passing case whose last StaleAfterUnknowns runs were all
// unknown: it passed once, but nothing has observed the answer since.
func (c TruthCase) Stale() bool {
	if c.State != CasePassing || len(c.History) < StaleAfterUnknowns {
		return false
	}
	for _, r := range c.History[len(c.History)-StaleAfterUnknowns:] {
		if r.Result != ResultUnknown {
			return false
		}
	}
	return true
}

// Run is one recorded probe run.
type Run struct {
	At     time.Time `json:"at"`
	Result string    `json:"result"`
}

// NewTruthCase pins a report. SubjectID is optional: empty is the report's
// own subject, which must then be of the probe's subject kind.
type NewTruthCase struct {
	ReportID  string
	Probe     string
	Field     string
	Predicate string
	Expected  any
	SubjectID string
}

// Outcome is one truth case's result from a run.
type Outcome struct {
	CaseID    string
	ReportID  string
	Probe     string
	Field     string
	Predicate string
	Result    string
	// Observed is the observed value as JSON ("" when the read failed);
	// Detail says why a result is fail or unknown.
	Observed string
	Detail   string
	// State is the case's state after the run; Regressed says this run
	// turned a passing case into a regression. Both are only set by a run
	// that records.
	State     string
	Regressed bool
}

// Summary counts one re-check run.
type Summary struct {
	Total   int
	Pass    int
	Fail    int
	Unknown int
	// Skipped counts the cases the run's time budget left unread; they are
	// not recorded, so they keep their last result.
	Skipped   int
	Regressed []string // case ids, at most MaxSummaryRegressed
	// RegressedCount counts every regression, also those not listed.
	RegressedCount int
}

// MaxSummaryRegressed bounds the regressed ids a summary lists.
const MaxSummaryRegressed = 10

var (
	ErrNotFound = errors.New("correctness: not found")
	// ErrForbidden: the caller's role or credential does not allow the call.
	ErrForbidden = errors.New("correctness: not allowed")
	// ErrWrongState: the report or case is not in a state that allows this.
	ErrWrongState = errors.New("correctness: not possible in its current state")
	ErrInvalid    = errors.New("correctness: invalid request")
	ErrTooMany    = errors.New("correctness: limit reached")
	// ErrRateLimited: the caller's per-user budget for this call is spent.
	ErrRateLimited = errors.New("correctness: rate limited")
)

// RateLimitError is ErrRateLimited with the wait until the budget refills.
type RateLimitError struct{ Wait time.Duration }

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("correctness: rate limited: retry in %ds", e.RetryAfter())
}

func (e *RateLimitError) Is(target error) bool { return target == ErrRateLimited }

// RetryAfter is the wait in whole seconds, at least 1.
func (e *RateLimitError) RetryAfter() int {
	return max(1, int(e.Wait.Seconds()+0.999))
}

// manualMoves are the moves an admin makes by hand. passing is earned only by
// an observed pass (NextAfterRun), never set.
var manualMoves = map[string][]string{
	StatusReported:           {StatusVerifying, StatusConfirmed, StatusRefuted},
	StatusVerifying:          {StatusConfirmed, StatusRefuted},
	StatusConfirmed:          {StatusFixProposed, StatusFixedPendingDeploy, StatusRefuted},
	StatusFixProposed:        {StatusFixedPendingDeploy, StatusConfirmed},
	StatusFixedPendingDeploy: {StatusConfirmed},
	StatusRefuted:            {StatusVerifying},
}

// CanMove reports whether an admin may move a report from one status to
// another by hand.
func CanMove(from, to string) bool {
	for _, s := range manualMoves[from] {
		if s == to {
			return true
		}
	}
	return false
}

// Pinnable reports whether a report in this status can be pinned: it was
// confirmed, and no truth case has passed it yet.
func Pinnable(status string) bool {
	return status == StatusConfirmed || status == StatusFixProposed || status == StatusFixedPendingDeploy
}

// NextAfterRun is what one recorded run does to a truth case and its report.
// An unknown result changes nothing: it is neither a pass nor a fail. A pass
// makes the case passing and moves a confirmed, fix_proposed or
// fixed_pending_deploy report to passing. A fail on a passing case is a
// regression: the case is regressed and its report goes back to confirmed. A
// fail on a case that never passed leaves both where they are.
func NextAfterRun(caseState, reportStatus, result string) (nextCase, nextReport string, regressed bool) {
	switch result {
	case ResultPass:
		if Pinnable(reportStatus) {
			reportStatus = StatusPassing
		}
		return CasePassing, reportStatus, false
	case ResultFail:
		if caseState == CasePassing {
			if reportStatus == StatusPassing {
				reportStatus = StatusConfirmed
			}
			return CaseRegressed, reportStatus, true
		}
		return caseState, reportStatus, false
	}
	return caseState, reportStatus, false
}

// AppendRun adds run to history, keeping the newest MaxHistory.
func AppendRun(history []Run, run Run) []Run {
	out := append(append([]Run(nil), history...), run)
	if len(out) > MaxHistory {
		out = out[len(out)-MaxHistory:]
	}
	return out
}

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// validID reports whether id has the shape of a stored id, so a malformed id
// is not found rather than a storage error.
func validID(id string) bool { return uuidRE.MatchString(id) }

// cleanText trims s and checks it is storable text no longer than maxRunes.
func cleanText(field, s string, required bool, maxRunes int) (string, error) {
	s = strings.TrimSpace(s)
	switch {
	case required && s == "":
		return "", fmt.Errorf("%w: %s is required", ErrInvalid, field)
	case !utf8.ValidString(s) || strings.ContainsRune(s, 0):
		return "", fmt.Errorf("%w: %s must be valid UTF-8 without NUL bytes", ErrInvalid, field)
	case strings.IndexFunc(s, func(r rune) bool { return unicode.Is(unicode.Cf, r) }) >= 0:
		// Bidi overrides and zero-width characters change how the text reads
		// to the person who verifies the report.
		return "", fmt.Errorf("%w: %s must not contain invisible formatting characters (bidi overrides, zero-width marks)", ErrInvalid, field)
	case utf8.RuneCountInString(s) > maxRunes:
		return "", fmt.Errorf("%w: %s is longer than %d characters", ErrInvalid, field, maxRunes)
	}
	return s, nil
}

// isHidden reports a control or format character: never part of an id, and
// able to change how the text around it reads.
func isHidden(r rune) bool { return unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) }

// cleanID trims an id-like value and bounds it.
func cleanID(field, s string) (string, error) {
	s, err := cleanText(field, s, true, MaxIDBytes)
	if err != nil {
		return "", err
	}
	if strings.IndexFunc(s, isHidden) >= 0 {
		return "", fmt.Errorf("%w: %s must not contain control or invisible formatting characters", ErrInvalid, field)
	}
	if len(s) > MaxIDBytes {
		return "", fmt.Errorf("%w: %s is longer than %d bytes", ErrInvalid, field, MaxIDBytes)
	}
	return s, nil
}

// SplitEdge splits an edge subject id into its source, edge type and target.
func SplitEdge(id string) (src, edgeType, dst string, ok bool) {
	parts := strings.Split(id, "|")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

// cleanSubject checks a subject kind and id.
func cleanSubject(kind, id string) (string, string, error) {
	kind = strings.TrimSpace(kind)
	if kind != SubjectFinding && kind != SubjectAsset && kind != SubjectEdge {
		return "", "", fmt.Errorf("%w: subject_kind must be finding, asset or edge", ErrInvalid)
	}
	id, err := cleanID("subject_id", id)
	if err != nil {
		return "", "", err
	}
	if _, _, _, ok := SplitEdge(id); kind == SubjectEdge && !ok {
		return "", "", fmt.Errorf("%w: an edge's subject_id is <src_id>|<edge_type>|<dst_id>", ErrInvalid)
	}
	return kind, id, nil
}
