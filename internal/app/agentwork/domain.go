// Package agentwork is how agents take part in remediation without ever
// deciding it (ADR 104, within ADR 087). An agent proposes a fix; a person
// approves, denies or asks for changes; the agent revises, asks other agents
// for a second opinion, and carries out an approved fix through the executor,
// which checks the person's recorded approval itself. A queue carries the work
// between them: investigations a person hands to agents, review requests, and
// each decision on an agent's proposal.
//
// Nothing here runs a cloud change, and nothing an agent writes here changes a
// score, a finding or a suppression.
package agentwork

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Proposal statuses. pending waits for a person; approved may be carried out
// until its approval expires; changes_requested waits for a revision.
const (
	StatusPending          = "pending"
	StatusApproved         = "approved"
	StatusDenied           = "denied"
	StatusChangesRequested = "changes_requested"
	StatusSuperseded       = "superseded"
	StatusWithdrawn        = "withdrawn"
	StatusExecuting        = "executing"
	StatusExecuted         = "executed"
	StatusFailed           = "failed"
	StatusOutcomeUnknown   = "outcome_unknown"
	// StatusExpired is never stored: an approved proposal whose approval ran
	// out reads as expired.
	StatusExpired = "expired"
)

// Proposal kinds. A cloud_action proposal is a fix the executor can run after
// a person approves it. A code_fix proposal (ADR 107) is a person's yes to an
// agent opening a pull request for one plan: it names no connector and no
// action, and approving it runs nothing in Vulngraph.
const (
	ProposalCloudAction = "cloud_action"
	ProposalCodeFix     = "code_fix"

	// CodeFixAction is the action a code_fix proposal stores. It is not an
	// executor.Action, and the executor refuses it as unknown.
	CodeFixAction = "code_fix"
)

// Review verdicts.
const (
	VerdictAgree        = "agree"
	VerdictDisagree     = "disagree"
	VerdictNeedsChanges = "needs_changes"
)

// Work item kinds and statuses.
const (
	KindInvestigate     = "investigate"
	KindReview          = "review"
	KindProposalDecided = "proposal_decided"

	WorkOpen      = "open"
	WorkClaimed   = "claimed"
	WorkDone      = "done"
	WorkCancelled = "cancelled"
)

// Subject kinds a work item is about.
const (
	SubjectFinding  = "finding"
	SubjectAsset    = "asset"
	SubjectProposal = "proposal"
)

// Who made something.
const (
	ByPerson = "person"
	ByAgent  = "agent"
	BySystem = "system"
)

// Limits.
const (
	MaxRationaleRunes    = 4000
	MaxNotesRunes        = 4000
	MaxTitleRunes        = 200
	MaxInstructionsRunes = 4000
	MaxResultRunes       = 8000
	MaxReasonRunes       = 2000
	// MaxSummaryRunes bounds a code fix's one-line summary, and
	// MaxPatchSummaryRunes the text beside it describing the change.
	MaxSummaryRunes      = 200
	MaxPatchSummaryRunes = 2000
	MaxCodeFixPathRunes  = 512
	MaxIDBytes           = 512
	// MaxOpenProposalsPerAgent bounds what one agent can put in front of people.
	MaxOpenProposalsPerAgent = 50
	// MaxOpenWorkItems bounds the queue as a whole.
	MaxOpenWorkItems = 5000
	// MaxOpenReviewRequests bounds the review requests open on one proposal,
	// so one agent cannot fill the queue people hand work through.
	MaxOpenReviewRequests = 5
	// MaxReviewsPerProposal bounds second opinions on one revision.
	MaxReviewsPerProposal = 10
	// MaxRevisions bounds how often one proposal is revised.
	MaxRevisions = 20
	// DefaultApprovalTTL is how long an approval counts unless configured
	// otherwise; MaxApprovalTTL caps the setting.
	DefaultApprovalTTL = 24 * time.Hour
	MaxApprovalTTL     = 7 * 24 * time.Hour
	// DestructiveApprovalTTL caps the approval of a destructive change (one
	// the executor gates on a second admin: a stop, a start that undoes a
	// containment, a delete), whatever AGENT_APPROVAL_TTL says: the longer it
	// waits, the more likely the estate has moved under it. The executor holds
	// stored approvals to the same bound (executor.DestructiveApprovalTTL).
	DestructiveApprovalTTL = time.Hour
	// WorkItemTTL is how long an item stays in the queue unclaimed or undone.
	WorkItemTTL = 7 * 24 * time.Hour
	// LeaseTTL is how long a claim holds an item before another agent may
	// take it.
	LeaseTTL = 30 * time.Minute
	// MaxListLimit caps one list call.
	MaxListLimit = 200
)

// Proposal is one revision of a fix an agent proposed.
type Proposal struct {
	// Kind is ProposalCloudAction or ProposalCodeFix.
	Kind         string
	ID           string
	RootID       string
	Revision     int
	SupersedesID string
	Status       string
	FindingID    string
	WorkItemID   string
	ConnectorID  string
	Action       string
	Params       map[string]string
	// Plan is what the change would do, rendered by the executor; PlanHash
	// binds an approval to it.
	Plan        string
	PlanHash    string
	Destructive bool
	Rationale   string
	// Agent names the credential that proposed it ("identity:<id>",
	// "oauth:<grant id>" or "key:<id>"); ProposedBy is that credential's owner.
	Agent            string
	ProposedByUserID string
	ProposedBy       string
	CreatedAt        time.Time
	UpdatedAt        time.Time
	DecidedByUserID  string
	DecidedBy        string
	DecidedAt        time.Time
	DecisionReason   string
	// ApproverAuthority and ApprovalExpiresAt are set when it was approved.
	ApproverAuthority int64
	ApprovalExpiresAt time.Time
	ExecutedAt        time.Time
	ExecutionDetail   string
	ExecutionError    string
	Reviews           []Review
}

// EffectiveStatus is Status, with an approval that ran out read as expired.
func (p Proposal) EffectiveStatus(now time.Time) string {
	if p.Status == StatusApproved && !now.Before(p.ApprovalExpiresAt) {
		return StatusExpired
	}
	return p.Status
}

// Review is a second opinion on one revision.
type Review struct {
	ID           string
	ProposalID   string
	Verdict      string
	Notes        string
	Reviewer     string
	ReviewerKind string
	Agent        string
	CreatedAt    time.Time
}

// WorkItem is one entry in the agents' queue.
type WorkItem struct {
	ID            string
	Kind          string
	Status        string
	SubjectKind   string
	SubjectID     string
	Title         string
	Instructions  string
	Assignee      string
	ExcludeAgent  string
	CreatedBy     string
	CreatedByKind string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	ClaimedBy     string
	ClaimedAt     time.Time
	LeaseUntil    time.Time
	CompletedAt   time.Time
	Result        string
}

// EffectiveStatus is Status, with an unfinished item past its expiry read as
// expired and a claim whose lease ran out read as open.
func (w WorkItem) EffectiveStatus(now time.Time) string {
	switch {
	case (w.Status == WorkOpen || w.Status == WorkClaimed) && !now.Before(w.ExpiresAt):
		return StatusExpired
	case w.Status == WorkClaimed && !now.Before(w.LeaseUntil):
		return WorkOpen
	}
	return w.Status
}

// NewProposal is an agent's proposal of one fix.
type NewProposal struct {
	ConnectorID string
	Action      string
	Params      map[string]string
	FindingID   string
	WorkItemID  string
	Rationale   string
}

// NewCodeFix is an agent's proposal to open a pull request. Repo, Path and
// Reviewers come from Vulngraph's own plan (codefix), never from the agent's
// words; the agent supplies the summary and what the change would be.
type NewCodeFix struct {
	FindingID    string
	Repo         string
	Path         string
	Reviewers    string
	Summary      string
	PatchSummary string
	Rationale    string
	WorkItemID   string
}

// NewWorkItem is a request to queue work for agents.
type NewWorkItem struct {
	Kind         string
	SubjectKind  string
	SubjectID    string
	Title        string
	Instructions string
	// Assignee addresses one agent ("identity:<id>", "oauth:<grant id>" or
	// "key:<id>"); empty is
	// any agent.
	Assignee string
	// excludeAgent keeps the item from one agent: a review request from the
	// agent whose proposal it is.
	excludeAgent string
}

// AuditEvent is one row of the shared insert-only audit_events trail.
type AuditEvent struct {
	TS         time.Time
	Actor      string
	Action     string
	TargetType string
	TargetID   string
	Details    string
}

// Audit actions.
const (
	AuditPropose      = "agent.proposal.submit"
	AuditRevise       = "agent.proposal.revise"
	AuditWithdraw     = "agent.proposal.withdraw"
	AuditDecide       = "agent.proposal.decide"
	AuditExecute      = "agent.proposal.execute"
	AuditReview       = "agent.proposal.review"
	AuditWorkCreate   = "agent.work.create"
	AuditWorkClaim    = "agent.work.claim"
	AuditWorkComplete = "agent.work.complete"
	AuditWorkCancel   = "agent.work.cancel"
	AuditWorkRelease  = "agent.work.release"
	// AuditExecuteSwept records a run the sweep found cut off mid-flight.
	AuditExecuteSwept = "agent.proposal.outcome_unknown"
	// AuditActorSystem is the actor of rows the sweep writes.
	AuditActorSystem   = "system"
	AuditTargetProp    = "agent_proposal"
	AuditTargetWork    = "agent_work_item"
	AuditActorUnknown  = "unknown"
	auditDetailsAgent  = "agent"
	auditDetailsStatus = "status"
)

var (
	ErrNotFound = errors.New("agentwork: not found")
	// ErrNeedsAgent: the call needs an agent's credential (an API key or an
	// agent access token), and came on a session.
	ErrNeedsAgent = errors.New("agentwork: only an agent's credential can do this")
	// ErrNeedsPerson: deciding a proposal or queueing an investigation needs a
	// person on a signed-in session.
	ErrNeedsPerson = errors.New("agentwork: only a person on a signed-in session can do this")
	// ErrForbidden: the caller's role or credential does not allow the call.
	ErrForbidden = errors.New("agentwork: not allowed")
	// ErrNotYours: the proposal or work item belongs to another agent.
	ErrNotYours = errors.New("agentwork: this belongs to another agent")
	// ErrOwnProposal: a person cannot decide a proposal their own credential
	// made, and an agent cannot review its own proposal.
	ErrOwnProposal = errors.New("agentwork: the proposer cannot decide or review its own proposal")
	// ErrWrongState: the proposal or item is not in a state that allows this.
	ErrWrongState = errors.New("agentwork: not possible in its current state")
	ErrInvalid    = errors.New("agentwork: invalid request")
	ErrTooMany    = errors.New("agentwork: limit reached")
	// ErrNotRunnable: the executor cannot run the proposed action here.
	ErrNotRunnable = errors.New("agentwork: the executor cannot run this action on that connector")
)

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// validID reports whether id has the shape of a stored id, so a malformed id
// is not found rather than a storage error.
func validID(id string) bool { return uuidRE.MatchString(id) }

// cleanText trims s and checks it is storable text no longer than max runes.
// field names it in the error.
func cleanText(field, s string, required bool, maxRunes int) (string, error) {
	s = strings.TrimSpace(s)
	switch {
	case required && s == "":
		return "", fmt.Errorf("%w: %s is required", ErrInvalid, field)
	case !utf8.ValidString(s) || strings.ContainsRune(s, 0):
		return "", fmt.Errorf("%w: %s must be valid UTF-8 without NUL bytes", ErrInvalid, field)
	case utf8.RuneCountInString(s) > maxRunes:
		return "", fmt.Errorf("%w: %s is longer than %d characters", ErrInvalid, field, maxRunes)
	}
	return s, nil
}

// isHidden reports a control or format character (bidi overrides, zero-width
// joiners and the like): never part of an id or a resource name, and able to
// change how the text around it reads.
func isHidden(r rune) bool { return unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) }

// cleanID trims an id-like value and bounds it.
func cleanID(field, s string, required bool) (string, error) {
	s, err := cleanText(field, s, required, MaxIDBytes)
	if err != nil {
		return "", err
	}
	if strings.IndexFunc(s, isHidden) >= 0 {
		return "", fmt.Errorf("%w: %s must not contain control or invisible formatting characters", ErrInvalid, field)
	}
	if len(s) > MaxIDBytes {
		return "", fmt.Errorf("%w: %s is too long", ErrInvalid, field)
	}
	return s, nil
}

// ValidAgentRef reports whether s names an agent credential.
func ValidAgentRef(s string) bool {
	kind, id, ok := strings.Cut(s, ":")
	return ok && (kind == "identity" || kind == "key" || kind == "oauth") && id != "" && len(s) <= MaxIDBytes
}
