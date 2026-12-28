package agentwork

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/executor"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Repo persists proposals, reviews and work items. PGRepo implements it.
type Repo interface {
	InsertProposal(ctx context.Context, p Proposal, now time.Time, maxOpen int) (Proposal, error)
	InsertRevision(ctx context.Context, oldID string, next Proposal, now time.Time) (Proposal, error)
	Withdraw(ctx context.Context, id string, now time.Time) (Proposal, error)
	Decide(ctx context.Context, id string, d Decision, notice NewWorkItem, noticeExpires, now time.Time) (Proposal, error)
	GetProposal(ctx context.Context, id string) (Proposal, error)
	ListProposals(ctx context.Context, f ProposalFilter) ([]Proposal, error)
	StartExecution(ctx context.Context, id string, now time.Time) (Proposal, error)
	FinishExecution(ctx context.Context, id, status, detail, execErr string, now time.Time) (Proposal, error)
	InsertReview(ctx context.Context, rv Review, itemID, result string, now time.Time, max int) (Review, error)
	MarkStaleExecutions(ctx context.Context, startedBefore, now time.Time) ([]string, error)
	InsertWorkItem(ctx context.Context, w NewWorkItem, byKind, by string, expires, now time.Time, maxOpen int) (WorkItem, error)
	GetWorkItem(ctx context.Context, id string) (WorkItem, error)
	ListWorkForAgent(ctx context.Context, agent string, kinds []string, assignedOnly bool, now time.Time, limit int) ([]WorkItem, error)
	ListWorkItems(ctx context.Context, statuses []string, after *PageCursor, limit int) ([]WorkItem, error)
	Claim(ctx context.Context, id, agent string, assignedOnly bool, lease, now time.Time) (WorkItem, error)
	Complete(ctx context.Context, id, agent, result string, now time.Time) (WorkItem, error)
	Release(ctx context.Context, id, agent string) (WorkItem, error)
	Cancel(ctx context.Context, id string, now time.Time) (WorkItem, error)
}

// Planner resolves a proposed action the way the executor will run it, and
// says whether an admin may approve one now. *executor.Service implements it.
type Planner interface {
	DescribePlan(ctx context.Context, connectorID string, action executor.Action, params map[string]string) (executor.PlanPreview, error)
	CheckApprover(u auth.User) error
}

// Auditor appends to the insert-only audit trail. *CHAuditRepo implements it.
type Auditor interface {
	RecordAudit(ctx context.Context, e AuditEvent) error
}

// RunFunc carries out an approved proposal on the strength of its stored
// approval. The MCP transport supplies it (it builds the executor's request),
// so this package never constructs an execution itself.
type RunFunc func(ctx context.Context, p Proposal, a executor.StoredApproval) (executor.ExecutionResult, error)

type Service struct {
	repo        Repo
	planner     Planner
	audit       Auditor // nil = auditing disabled (unit tests)
	approvalTTL time.Duration
	dir         Directory // nil = no display names
	now         func() time.Time
}

func NewService(repo Repo, planner Planner) *Service {
	return &Service{repo: repo, planner: planner, approvalTTL: DefaultApprovalTTL, now: time.Now}
}

// WithAudit attaches the audit sink. Every wiring that serves requests sets it.
func (s *Service) WithAudit(a Auditor) *Service {
	s.audit = a
	return s
}

// WithApprovalTTL sets how long an approval counts, bounded to
// (0, MaxApprovalTTL]; anything else keeps DefaultApprovalTTL.
func (s *Service) WithApprovalTTL(d time.Duration) *Service {
	if d > 0 && d <= MaxApprovalTTL {
		s.approvalTTL = d
	}
	return s
}

// caller is who a request came from.
type caller struct {
	user auth.User
	// agent names the agent credential, "" on a session.
	agent string
}

func (c caller) name() string {
	if c.user.Email != "" {
		return c.user.Email
	}
	if c.user.ID != "" {
		return c.user.ID
	}
	return AuditActorUnknown
}

// callerFrom reads the request's principal. An inventory key, which may only
// submit packages, is never an agent here.
func callerFrom(ctx context.Context) (caller, error) {
	u, ok := auth.UserFromContext(ctx)
	if !ok || u.ID == "" || auth.BypassFromContext(ctx) {
		return caller{}, fmt.Errorf("%w: no identified caller", ErrForbidden)
	}
	c := caller{user: u}
	if k, ok := auth.APIKeyFromContext(ctx); ok {
		if k.Scope == auth.ScopeInventory {
			return caller{}, fmt.Errorf("%w: an inventory key cannot use the agent queue", ErrForbidden)
		}
		c.agent = k.Principal()
	}
	return c, nil
}

// agentCaller is callerFrom for calls only an agent makes, with at least role.
func agentCaller(ctx context.Context, role auth.Role) (caller, error) {
	c, err := callerFrom(ctx)
	if err != nil {
		return caller{}, err
	}
	if c.agent == "" {
		return caller{}, ErrNeedsAgent
	}
	if c.user.Role.Privilege() < role.Privilege() {
		return caller{}, fmt.Errorf("%w: needs the %s role", ErrForbidden, role)
	}
	return c, nil
}

// personCaller is callerFrom for calls only a person on a session makes.
func personCaller(ctx context.Context, role auth.Role) (caller, error) {
	c, err := callerFrom(ctx)
	if err != nil {
		return caller{}, err
	}
	if c.agent != "" {
		return caller{}, ErrNeedsPerson
	}
	if c.user.Role.Privilege() < role.Privilege() {
		return caller{}, fmt.Errorf("%w: needs the %s role", ErrForbidden, role)
	}
	return c, nil
}

// planError maps the executor's refusal of a proposed action to one the agent
// can act on, keeping its reason. An account-limited caller is not told why a
// target is outside the connector's scope: that reason quotes the connector's
// configured project or service account, which says where it points.
func planError(ctx context.Context, err error) error {
	if _, scoped := estatescope.From(ctx); scoped && errors.Is(err, executor.ErrOutsideConnectorScope) {
		return fmt.Errorf("%w: the target is outside the connector's scope", ErrNotRunnable)
	}
	for _, e := range []error{executor.ErrBadParams, executor.ErrCapabilityMissing, executor.ErrNoExecutionRole, executor.ErrOutsideConnectorScope} {
		if errors.Is(err, e) {
			return fmt.Errorf("%w: %s", ErrNotRunnable, strings.TrimPrefix(err.Error(), "executor: "))
		}
	}
	return err
}

func cleanParams(in map[string]string) (map[string]string, error) {
	if len(in) > 32 {
		return nil, fmt.Errorf("%w: at most 32 params", ErrInvalid)
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		k, err := cleanID("param name", k, true)
		if err != nil {
			return nil, err
		}
		if out[k], err = cleanID("param "+k, v, false); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Propose stores an agent's proposed fix for a person to decide. The action is
// resolved by the executor first, so a proposal that could never run is
// refused here rather than shown to a person. Admin agents only: a proposal is
// one step from a change.
func (s *Service) Propose(ctx context.Context, in NewProposal) (Proposal, error) {
	c, err := agentCaller(ctx, auth.RoleAdmin)
	if err != nil {
		return Proposal{}, fmt.Errorf("Propose: %w", err)
	}
	p, err := s.prepare(ctx, c, in)
	if err != nil {
		return Proposal{}, fmt.Errorf("Propose: %w", err)
	}
	p.ID = uuid.NewString()
	p.RootID, p.Revision = p.ID, 1
	saved, err := s.repo.InsertProposal(ctx, p, s.now(), MaxOpenProposalsPerAgent)
	if err != nil {
		return Proposal{}, fmt.Errorf("Propose: %w", err)
	}
	s.record(ctx, c, AuditPropose, AuditTargetProp, saved.ID, proposalDetails(saved))
	return saved, nil
}

// prepare validates a proposal's fields and resolves its plan.
func (s *Service) prepare(ctx context.Context, c caller, in NewProposal) (Proposal, error) {
	var err error
	p := Proposal{Kind: ProposalCloudAction, Agent: c.agent, ProposedByUserID: c.user.ID, ProposedBy: c.name()}
	if p.ConnectorID, err = cleanID("connector_id", in.ConnectorID, true); err != nil {
		return Proposal{}, err
	}
	if p.Action, err = cleanID("action", in.Action, true); err != nil {
		return Proposal{}, err
	}
	if p.FindingID, err = cleanID("finding_id", in.FindingID, false); err != nil {
		return Proposal{}, err
	}
	if in.WorkItemID != "" && !validID(in.WorkItemID) {
		return Proposal{}, fmt.Errorf("%w: work_item_id is not an id", ErrInvalid)
	}
	p.WorkItemID = in.WorkItemID
	if p.Rationale, err = cleanText("rationale", in.Rationale, true, MaxRationaleRunes); err != nil {
		return Proposal{}, err
	}
	params, err := cleanParams(in.Params)
	if err != nil {
		return Proposal{}, err
	}
	preview, err := s.planner.DescribePlan(ctx, p.ConnectorID, executor.Action(p.Action), params)
	if err != nil {
		return Proposal{}, planError(ctx, err)
	}
	if err := planInScope(ctx, preview); err != nil {
		return Proposal{}, err
	}
	p.Params, p.Plan, p.PlanHash, p.Destructive = preview.Params, preview.Plan, preview.PlanHash, preview.Destructive
	return p, nil
}

// ownProposal loads id and requires that agent c proposed it.
func (s *Service) ownProposal(ctx context.Context, c caller, id string) (Proposal, error) {
	if !validID(id) {
		return Proposal{}, ErrNotFound
	}
	p, err := s.repo.GetProposal(ctx, id)
	if err != nil {
		return Proposal{}, err
	}
	if p.Agent != c.agent {
		return Proposal{}, ErrNotYours
	}
	return p, nil
}

// Revise replaces an open proposal (pending, approved or changes requested)
// with a new revision: the old one is superseded, any approval of it is void,
// and its open review requests are cancelled. Fields left empty are kept.
func (s *Service) Revise(ctx context.Context, id string, in NewProposal) (Proposal, error) {
	c, err := agentCaller(ctx, auth.RoleAdmin)
	if err != nil {
		return Proposal{}, fmt.Errorf("Revise: %w", err)
	}
	old, err := s.ownProposal(ctx, c, id)
	if err != nil {
		return Proposal{}, fmt.Errorf("Revise: %w", err)
	}
	if old.Revision >= MaxRevisions {
		return Proposal{}, fmt.Errorf("Revise: %w: a proposal can be revised at most %d times; propose afresh", ErrTooMany, MaxRevisions-1)
	}
	if old.Kind == ProposalCodeFix {
		return s.reviseCodeFix(ctx, c, old, in)
	}
	if in.ConnectorID == "" {
		in.ConnectorID = old.ConnectorID
	}
	if in.Action == "" {
		in.Action = old.Action
	}
	if in.Params == nil {
		in.Params = old.Params
	}
	if in.FindingID == "" {
		in.FindingID = old.FindingID
	}
	if in.WorkItemID == "" {
		in.WorkItemID = old.WorkItemID
	}
	next, err := s.prepare(ctx, c, in)
	if err != nil {
		return Proposal{}, fmt.Errorf("Revise: %w", err)
	}
	next.ID, next.RootID, next.Revision, next.SupersedesID = uuid.NewString(), old.RootID, old.Revision+1, old.ID
	saved, err := s.repo.InsertRevision(ctx, old.ID, next, s.now())
	if err != nil {
		return Proposal{}, fmt.Errorf("Revise: %w", err)
	}
	d := proposalDetails(saved)
	d["supersedes"] = old.ID
	d["superseded_status"] = old.Status
	s.record(ctx, c, AuditRevise, AuditTargetProp, saved.ID, d)
	return saved, nil
}

// Withdraw closes one of the agent's own open proposals.
func (s *Service) Withdraw(ctx context.Context, id string) (Proposal, error) {
	c, err := agentCaller(ctx, auth.RoleAdmin)
	if err != nil {
		return Proposal{}, fmt.Errorf("Withdraw: %w", err)
	}
	if _, err := s.ownProposal(ctx, c, id); err != nil {
		return Proposal{}, fmt.Errorf("Withdraw: %w", err)
	}
	p, err := s.repo.Withdraw(ctx, id, s.now())
	if err != nil {
		return Proposal{}, fmt.Errorf("Withdraw: %w", err)
	}
	s.record(ctx, c, AuditWithdraw, AuditTargetProp, p.ID, proposalDetails(p))
	return p, nil
}

// Get returns one proposal with its reviews. Any signed-in caller: an agent
// reviewing it needs to read it.
func (s *Service) Get(ctx context.Context, id string) (Proposal, error) {
	c, err := callerFrom(ctx)
	if err != nil {
		return Proposal{}, fmt.Errorf("Get: %w", err)
	}
	if !validID(id) {
		return Proposal{}, fmt.Errorf("Get: %w", ErrNotFound)
	}
	p, err := s.repo.GetProposal(ctx, id)
	if err != nil {
		return Proposal{}, fmt.Errorf("Get: %w", err)
	}
	if err := s.proposalInScope(ctx, c, p); err != nil {
		return Proposal{}, fmt.Errorf("Get: %w", err)
	}
	return p, nil
}

// proposalInScope lets an account-limited agent see another agent's
// proposal only when the change runs in one of its accounts; one outside
// them reads as absent. Its own proposals were checked when it made them.
func (s *Service) proposalInScope(ctx context.Context, c caller, p Proposal) error {
	if _, scoped := estatescope.From(ctx); !scoped || p.Agent == c.agent {
		return nil
	}
	if p.Kind == ProposalCodeFix {
		return ErrNotFound // a repo belongs to no account: it is never shown to a limited credential
	}
	preview, err := s.planner.DescribePlan(ctx, p.ConnectorID, executor.Action(p.Action), p.Params)
	if err != nil || planInScope(ctx, preview) != nil {
		return ErrNotFound
	}
	return nil
}

// ProposalPage is one page of List. Truncated says more proposals exist past
// it, counted before the scope filter drops any; NextCursor (ProposalFilter
// After, decoded) reads them, and is "" when nothing more exists.
type ProposalPage struct {
	Items      []Proposal
	Truncated  bool
	NextCursor string
}

// List returns proposals, newest first, with their reviews. mine limits an
// agent to its own.
func (s *Service) List(ctx context.Context, f ProposalFilter, mine bool) (ProposalPage, error) {
	c, err := callerFrom(ctx)
	if err != nil {
		return ProposalPage{}, fmt.Errorf("List: %w", err)
	}
	if mine {
		if c.agent == "" {
			return ProposalPage{}, fmt.Errorf("List: %w", ErrNeedsAgent)
		}
		f.Agent = c.agent
	}
	for _, st := range f.Statuses {
		if !validProposalStatus(st) {
			return ProposalPage{}, fmt.Errorf("List: %w: unknown status %q", ErrInvalid, st)
		}
	}
	limit := clampLimit(f.Limit)
	f.Limit = limit + 1 // the extra row says whether more exist
	rows, err := s.repo.ListProposals(ctx, f)
	if err != nil {
		return ProposalPage{}, fmt.Errorf("List: %w", err)
	}
	var p ProposalPage
	p.Items, p.Truncated, p.NextCursor = cutPage(rows, limit, proposalKey)
	if _, scoped := estatescope.From(ctx); scoped {
		// A code fix names a repo, which belongs to no account: not another agent's, and not even a listing's.
		p.Items = slices.DeleteFunc(p.Items, func(p Proposal) bool { return p.Kind == ProposalCodeFix && p.Agent != c.agent })
	}
	return p, nil
}

func validProposalStatus(s string) bool {
	switch s {
	case StatusPending, StatusApproved, StatusDenied, StatusChangesRequested, StatusSuperseded,
		StatusWithdrawn, StatusExecuting, StatusExecuted, StatusFailed, StatusOutcomeUnknown:
		return true
	}
	return false
}

func clampLimit(n int) int {
	if n <= 0 || n > MaxListLimit {
		return MaxListLimit
	}
	return n
}

// Decide records a person's decision on a pending proposal and queues it for
// the agent: approve, deny, or ask for changes (with a reason). Admins on a
// signed-in session only, and never on a proposal their own credential made:
// the approval is the person's half of the two-person rule. Approving needs an
// admin old enough to approve now (the executor measures the approval at the
// time it was given, so waiting does not make a too-new one count), and
// re-resolves the plan first; if the connector changed so the plan no longer
// matches what the agent proposed, the proposal must be revised. An approval
// of a destructive change, which includes starting a contained instance,
// counts for at most DestructiveApprovalTTL.
func (s *Service) Decide(ctx context.Context, id, status, reason string) (Proposal, error) {
	c, err := personCaller(ctx, auth.RoleAdmin)
	if err != nil {
		return Proposal{}, fmt.Errorf("Decide: %w", err)
	}
	if status != StatusApproved && status != StatusDenied && status != StatusChangesRequested {
		return Proposal{}, fmt.Errorf("Decide: %w: decision must be approved, denied or changes_requested", ErrInvalid)
	}
	if reason, err = cleanText("reason", reason, status != StatusApproved, MaxReasonRunes); err != nil {
		return Proposal{}, fmt.Errorf("Decide: %w", err)
	}
	if !validID(id) {
		return Proposal{}, fmt.Errorf("Decide: %w", ErrNotFound)
	}
	p, err := s.repo.GetProposal(ctx, id)
	if err != nil {
		return Proposal{}, fmt.Errorf("Decide: %w", err)
	}
	if p.ProposedByUserID == c.user.ID {
		return Proposal{}, fmt.Errorf("Decide: %w: the proposing credential is yours", ErrOwnProposal)
	}
	now := s.now()
	d := Decision{Status: status, DecidedByUserID: c.user.ID, DecidedBy: c.name(), Reason: reason}
	if status == StatusApproved {
		if c.user.AuthorityVersion <= 0 {
			return Proposal{}, fmt.Errorf("Decide: %w: your admin authority is not recorded", ErrForbidden)
		}
		if err := s.planner.CheckApprover(c.user); err != nil {
			return Proposal{}, fmt.Errorf("Decide: %w: %s", ErrForbidden, strings.TrimPrefix(err.Error(), "executor: "))
		}
		ttl := s.approvalTTL
		if p.Kind != ProposalCodeFix {
			preview, err := s.planner.DescribePlan(ctx, p.ConnectorID, executor.Action(p.Action), p.Params)
			if err != nil {
				return Proposal{}, fmt.Errorf("Decide: %w", planError(ctx, err))
			}
			if preview.PlanHash != p.PlanHash {
				return Proposal{}, fmt.Errorf("Decide: %w: the plan now reads %q, not what was proposed; ask for changes", ErrWrongState, preview.Plan)
			}
			if preview.Destructive {
				ttl = min(ttl, DestructiveApprovalTTL)
			}
		}
		d.ApproverAuthority, d.ApprovalExpiresAt = c.user.AuthorityVersion, now.Add(ttl)
	}
	saved, err := s.repo.Decide(ctx, id, d, decisionNotice(p, d), now.Add(WorkItemTTL), now)
	if err != nil {
		return Proposal{}, fmt.Errorf("Decide: %w", err)
	}
	details := proposalDetails(saved)
	details["reason"] = reason
	s.record(ctx, c, AuditDecide, AuditTargetProp, saved.ID, details)
	return saved, nil
}

// decisionNotice is the work item that tells the proposing agent what a
// person decided.
func decisionNotice(p Proposal, d Decision) NewWorkItem {
	n := NewWorkItem{Kind: KindProposalDecided, SubjectKind: SubjectProposal, SubjectID: p.ID, Assignee: p.Agent}
	switch d.Status {
	case StatusApproved:
		n.Title = truncate("Approved: "+p.Plan, MaxTitleRunes)
		n.Instructions = fmt.Sprintf("%s approved this change. Carry it out with execute_proposal before %s; after that the "+
			"approval no longer counts and a revision needs a new one.", d.DecidedBy, d.ApprovalExpiresAt.UTC().Format(time.RFC3339))
		if p.Kind == ProposalCodeFix {
			n.Instructions = fmt.Sprintf("%s approved this plan. You may open the pull request now, with your own GitHub access; "+
				"Vulngraph opens nothing. Then record it with link_pull_request (pr_url and this proposal_id) before %s; after that "+
				"the approval no longer counts.", d.DecidedBy, d.ApprovalExpiresAt.UTC().Format(time.RFC3339))
		}
	case StatusDenied:
		n.Title = truncate("Denied: "+p.Plan, MaxTitleRunes)
		n.Instructions = d.DecidedBy + " denied this change: " + d.Reason
	default:
		n.Title = truncate("Changes requested: "+p.Plan, MaxTitleRunes)
		n.Instructions = d.DecidedBy + " asked for changes: " + d.Reason + ". Revise it with revise_proposal."
	}
	if d.Reason != "" && d.Status == StatusApproved {
		n.Instructions += " Note from the approver: " + d.Reason
	}
	n.Instructions = truncate(n.Instructions, MaxInstructionsRunes)
	return n
}

func truncate(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes-1]) + "…"
}

// Execute carries out an approved proposal, once, through run. Only the agent
// that proposed it may, while the approval counts; the executor then checks
// the approval itself (approver still an admin with the same authority,
// different from this agent's owner, the plan unchanged) before any cloud call.
// A refusal or failure is final for this revision: the agent revises and a
// person approves again.
func (s *Service) Execute(ctx context.Context, id string, run RunFunc) (Proposal, executor.ExecutionResult, error) {
	c, err := agentCaller(ctx, auth.RoleAdmin)
	if err != nil {
		return Proposal{}, executor.ExecutionResult{}, fmt.Errorf("Execute: %w", err)
	}
	own, err := s.ownProposal(ctx, c, id)
	if err != nil {
		return Proposal{}, executor.ExecutionResult{}, fmt.Errorf("Execute: %w", err)
	}
	if own.Kind == ProposalCodeFix {
		return Proposal{}, executor.ExecutionResult{}, fmt.Errorf("Execute: %w: a code-fix proposal runs nothing; open the pull request and link it with link_pull_request", ErrWrongState)
	}
	if _, scoped := estatescope.From(ctx); scoped {
		// The connector may have been repointed since the proposal.
		preview, err := s.planner.DescribePlan(ctx, own.ConnectorID, executor.Action(own.Action), own.Params)
		if err != nil {
			return Proposal{}, executor.ExecutionResult{}, fmt.Errorf("Execute: %w", planError(ctx, err))
		}
		if err := planInScope(ctx, preview); err != nil {
			return Proposal{}, executor.ExecutionResult{}, fmt.Errorf("Execute: %w", err)
		}
	}
	now := s.now()
	p, err := s.repo.StartExecution(ctx, id, now)
	if err != nil {
		return Proposal{}, executor.ExecutionResult{}, fmt.Errorf("Execute: %w", err)
	}
	approval := executor.StoredApproval{
		ApproverID: p.DecidedByUserID, AuthorityVersion: p.ApproverAuthority, PlanHash: p.PlanHash,
		PlannedAt: p.CreatedAt, ApprovedAt: p.DecidedAt, ExpiresAt: p.ApprovalExpiresAt,
	}
	res, runErr := run(ctx, p, approval)
	status, detail, errText := StatusExecuted, res.Detail, ""
	switch {
	case errors.Is(runErr, executor.ErrOutcomeUnknown):
		status, errText = StatusOutcomeUnknown, runErr.Error()
	case runErr != nil:
		status, errText = StatusFailed, runErr.Error()
	}
	// Recorded detached from the caller: the change may already have landed.
	done, err := s.repo.FinishExecution(context.WithoutCancel(ctx), id, status, detail, errText, s.now())
	if err != nil {
		log.FromContext(ctx).Error().Err(err).Str("proposal_id", id).Str("outcome", status).
			Msg("agentwork: proposal outcome not recorded; the audit trail has the result")
		done = p
		done.Status, done.ExecutionDetail, done.ExecutionError = status, detail, errText
	}
	details := proposalDetails(done)
	details["outcome"] = status
	if errText != "" {
		details["error"] = errText
	}
	s.record(ctx, c, AuditExecute, AuditTargetProp, id, details)
	if runErr != nil {
		return done, res, fmt.Errorf("Execute: %w", runErr)
	}
	return done, res, nil
}

// planInScope refuses a plan outside an account-limited caller's accounts,
// or one whose account the connector does not name. The message never names
// the account: it would tell the agent where a connector points.
func planInScope(ctx context.Context, preview executor.PlanPreview) error {
	scope, ok := estatescope.From(ctx)
	if !ok {
		return nil
	}
	if preview.Account == "" || !scope.Has(preview.Account) {
		return fmt.Errorf("%w: this credential cannot act on that connector", ErrForbidden)
	}
	return nil
}

func proposalDetails(p Proposal) map[string]any {
	return map[string]any{
		"proposal_id": p.ID, "kind": p.Kind, "revision": p.Revision, auditDetailsStatus: p.Status, auditDetailsAgent: p.Agent,
		"connector_id": p.ConnectorID, "action": p.Action, "params": p.Params, "plan": p.Plan,
		"finding_id": p.FindingID, "destructive": p.Destructive,
	}
}

// record writes one audit row. A failed write is logged, not returned: the
// change is already committed.
func (s *Service) record(ctx context.Context, c caller, action, targetType, targetID string, details map[string]any) {
	if s.audit == nil {
		return
	}
	details["actor_user_id"] = c.user.ID
	maps.Copy(details, auth.CredentialAuditDetails(ctx))
	encoded := []byte("{}")
	if b, err := json.Marshal(details); err == nil {
		encoded = b
	}
	if err := s.audit.RecordAudit(ctx, AuditEvent{
		TS: s.now().UTC(), Actor: c.name(), Action: action, TargetType: targetType, TargetID: targetID, Details: string(encoded),
	}); err != nil {
		log.FromContext(ctx).Error().Err(err).Str("audit_action", action).Str("target_id", targetID).
			Msg("agentwork: AUDIT WRITE FAILED — an agent-work change has no audit row")
	}
}
