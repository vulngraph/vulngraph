// Package codefix is how an agent fixes a finding in code without Vulngraph
// ever writing code (ADR 107, within ADR 087). Vulngraph tells the agent where
// the fix goes and whether GitHub's own review is the approval; the agent opens
// the pull request with its own access; Vulngraph reads it back through its
// read-only App, links it to the finding and tracks it until the finding
// resolves.
//
// Nothing here changes a repo, a cloud resource, a score or a finding, and
// nothing here imports the executor.
package codefix

import (
	"errors"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// The two gates a plan carries.
const (
	// GatePRReview: GitHub enforces an approving review by people on the
	// default branch, so the agent may open the pull request at once.
	GatePRReview = "pr_review"
	// GateVulngraphApproval: a person approves the plan in Vulngraph first.
	GateVulngraphApproval = "vulngraph_approval"
)

// Gate is the decision and the facts it rests on.
type Gate struct {
	Kind     string
	Reason   string
	Warnings []string `json:"warnings,omitempty"`
}

// Where a target came from.
const (
	SourceFixLocation = "fix_location"
	SourceDeclared    = "declared"
)

// Source is one place the plan looked for the fix: the graph's evidence or a
// person's declaration, with how far to rely on it.
type Source struct {
	Kind         string
	Relation     string // for a declaration: deploys_from or module_source
	Repo         string
	Path         string
	Address      string `json:"address,omitempty"`
	ModulePath   string `json:"module_path,omitempty"`
	ModuleSource string `json:"module_source,omitempty"`
	Confidence   string // the graph's confidence, for fix_location
	Use          string // a declaration's use label (answer, verify_first, lead)
	Chosen       bool
}

// Target is where the agent should fix it.
type Target struct {
	Repo   string
	Path   string
	Source string
}

// GroundRule is a declared rule the agent must follow, with how far to rely on it.
type GroundRule struct {
	Text string
	Use  string
}

// Plan is where and how to fix a finding in code. Abstain means nothing is
// established: Reason says why, and no other field may be read as an answer.
type Plan struct {
	Abstain bool
	Reason  string

	FindingID string
	// CheckID is the finding's check, for the tag's branch name and for
	// precedents.
	CheckID           string
	AssetID           string
	Target            Target
	Sources           []Source
	OwnershipConflict string   `json:"ownership_conflict,omitempty"`
	MissingContext    []string `json:"missing_context,omitempty"`

	// Reviewers are the CODEOWNERS team for the path.
	Reviewers         string
	CodeownersState   string
	CodeownersPattern string
	GroundRules       []GroundRule
	// DeclaredKnown is false when the declarations could not be read: what a
	// person declared may exist and is not in this plan.
	DeclaredKnown bool

	Review asset.ReviewRequirement
	// DefaultBranch is the branch whose rule Review describes.
	DefaultBranch string
	Gate          Gate
}

// PRStates a link carries.
const (
	PROpen   = "open"
	PRClosed = "closed"
	PRMerged = "merged"
)

// Outcomes of a merged pull request.
const (
	OutcomeNone = ""
	// OutcomeFixed: the finding resolved as fixed after the merge, and the
	// resource was seen after the merge. That is correlation, not proof the pull
	// request did it, so it is shown as "resolved after the merge".
	OutcomeFixed     = "fixed"
	OutcomeUnchanged = "merged_unchanged"
)

// MergeRefusedPrefix starts the poll_error of a merge that was not the linked
// change, so a reader can tell it from a read that failed.
const MergeRefusedPrefix = "merged but is not what was linked"

// PollErrTrackingStopped is the poll_error of a link that stopped being
// tracked: MaxLinkAge passed with no final result.
const PollErrTrackingStopped = "tracking stopped: no final result within the tracking window"

// Limits.
const (
	// MaxLinksPerFinding bounds the pull requests linked to one finding.
	MaxLinksPerFinding = 5
	// MaxPRFilePages and PRFilesPerPage bound the changed-file list read of one
	// pull request: 300 files.
	MaxPRFilePages = 3
	PRFilesPerPage = 100
	// MaxTrackPerRun bounds the pull requests one tracking run polls.
	MaxTrackPerRun = 100
	// MaxLinkAge is how long a link is tracked after it was made, closed
	// links included so that a reopened pull request is seen.
	MaxLinkAge = 30 * 24 * time.Hour
	// DefaultSyncInterval is the GitHub sync interval when none is configured.
	DefaultSyncInterval = 2 * time.Hour
	// SyncBackoffCeiling mirrors the longest an unchanged connector goes between
	// syncs (jobs.backoffCeiling; TestRestampWriteIntervalFitsEveryStampReader
	// pins the two together).
	SyncBackoffCeiling = 12 * time.Hour
	// SettleWindow is how long after a merge the resource may still be
	// unchanged before the merge is flagged: deployments lag merges.
	SettleWindow = 24 * time.Hour
)

// Link is a pull request an agent opened for a finding, verified by reading it.
type Link struct {
	ID           string
	FindingID    string
	AssetID      string
	Repo         string
	Path         string
	Number       int
	URL          string
	Gate         string
	ProposalID   string
	Agent        string
	LinkedBy     string
	OutsideFiles int
	// OutsideIncomplete: more files were changed than were read, so
	// OutsideFiles is a lower bound.
	OutsideIncomplete bool
	// BaseRef is the branch the pull request targeted when it was linked.
	BaseRef string
	// Files are the files the pull request changed, read when it merged (at most
	// a bounded number are kept); FilesComplete is false when more were left unread.
	Files         []string
	FilesComplete bool
	// PRCreatedAt and PRAuthor are what GitHub reported at link time.
	PRCreatedAt time.Time
	PRAuthor    string
	State       string
	MergeCommit string
	MergedAt    time.Time
	Outcome     string
	OutcomeAt   time.Time
	LastPolled  time.Time
	PollError   string
	CreatedAt   time.Time
}

// Flagged is a merge that changed nothing: the pull request merged, the
// resource was seen later, and the finding is still open.
func (l Link) Flagged() bool { return l.Outcome == OutcomeUnchanged }

// PullRequest is what Vulngraph read of one pull request through its own App.
type PullRequest struct {
	// Repo is the base repo's full name as GitHub reports it.
	Repo        string
	Number      int
	HTMLURL     string
	State       string // open or closed
	Merged      bool
	MergeCommit string
	MergedAt    time.Time
	CreatedAt   time.Time
	// Author is the login that opened it.
	Author  string
	BaseRef string
	// Files are the changed paths read (a rename lists both names), at most
	// MaxPRFilePages pages; FilesComplete is false when more were left unread.
	Files         []string
	FilesComplete bool
}

var (
	ErrNotFound = errors.New("codefix: not found")
	// ErrForbidden: the credential may not do this (an account-limited one, or below admin).
	ErrForbidden = errors.New("codefix: not allowed")
	// ErrInvalid: the request is malformed, such as a pull request URL that is not one.
	ErrInvalid = errors.New("codefix: invalid request")
	// ErrRefused: the pull request does not match the plan; the reason says how.
	ErrRefused = errors.New("codefix: refused")
	// ErrTooMany: a bound was reached.
	ErrTooMany = errors.New("codefix: limit reached")
	// ErrPullRequestNotFound: GitHub has no such pull request in the repo.
	ErrPullRequestNotFound = errors.New("codefix: pull request not found")
	// ErrAmbiguousRepo: more than one enabled GitHub connector collects the repo
	// (github.com and an enterprise server, say), so which host its review rule
	// and pull requests belong to is not known.
	ErrAmbiguousRepo = errors.New("codefix: more than one GitHub connector collects the repo")
	// ErrProposalUsed: the approved proposal already carries another pull request.
	ErrProposalUsed = errors.New("codefix: proposal already used")
	// ErrUnreadable: the pull request could not be read (the App lacks Pull
	// requests: read, a rate limit, a network failure). It is not "absent".
	ErrUnreadable = errors.New("codefix: pull request could not be read")
)
