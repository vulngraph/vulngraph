package agentwork

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// CreateWork queues an investigation for agents: a finding or an asset to
// look into, with what a person wants from it. People only (analysts and
// admins); agents queue work for each other only as review requests.
func (s *Service) CreateWork(ctx context.Context, in NewWorkItem) (WorkItem, error) {
	c, err := personCaller(ctx, auth.RoleAnalyst)
	if err != nil {
		return WorkItem{}, fmt.Errorf("CreateWork: %w", err)
	}
	if in.Kind == "" {
		in.Kind = KindInvestigate
	}
	if in.Kind != KindInvestigate {
		return WorkItem{}, fmt.Errorf("CreateWork: %w: a person queues investigate items", ErrInvalid)
	}
	if in.SubjectKind != SubjectFinding && in.SubjectKind != SubjectAsset {
		return WorkItem{}, fmt.Errorf("CreateWork: %w: subject_kind must be finding or asset", ErrInvalid)
	}
	if in, err = cleanWork(in); err != nil {
		return WorkItem{}, fmt.Errorf("CreateWork: %w", err)
	}
	if in.SubjectID == "" {
		return WorkItem{}, fmt.Errorf("CreateWork: %w: subject_id is required", ErrInvalid)
	}
	now := s.now()
	w, err := s.repo.InsertWorkItem(ctx, in, ByPerson, c.name(), now.Add(WorkItemTTL), now, MaxOpenWorkItems)
	if err != nil {
		return WorkItem{}, fmt.Errorf("CreateWork: %w", err)
	}
	s.record(ctx, c, AuditWorkCreate, AuditTargetWork, w.ID, workDetails(w))
	return w, nil
}

func cleanWork(in NewWorkItem) (NewWorkItem, error) {
	var err error
	if in.SubjectID, err = cleanID("subject_id", in.SubjectID, false); err != nil {
		return in, err
	}
	if in.Title, err = cleanText("title", in.Title, true, MaxTitleRunes); err != nil {
		return in, err
	}
	if in.Instructions, err = cleanText("instructions", in.Instructions, false, MaxInstructionsRunes); err != nil {
		return in, err
	}
	if in.Assignee != "" && !ValidAgentRef(in.Assignee) {
		return in, fmt.Errorf("%w: assignee must be identity:<id>, oauth:<grant id> or key:<id>", ErrInvalid)
	}
	return in, nil
}

// RequestReview asks other agents for a second opinion on a proposal that is
// still open: a review item any agent but the proposer can take, or one
// agent if assignee names it. The proposing agent or a person may ask.
func (s *Service) RequestReview(ctx context.Context, proposalID, question, assignee string) (WorkItem, error) {
	c, err := callerFrom(ctx)
	if err != nil {
		return WorkItem{}, fmt.Errorf("RequestReview: %w", err)
	}
	if !validID(proposalID) {
		return WorkItem{}, fmt.Errorf("RequestReview: %w", ErrNotFound)
	}
	p, err := s.repo.GetProposal(ctx, proposalID)
	if err != nil {
		return WorkItem{}, fmt.Errorf("RequestReview: %w", err)
	}
	switch {
	case c.agent != "" && p.Agent != c.agent:
		return WorkItem{}, fmt.Errorf("RequestReview: %w: only the proposing agent or a person asks for reviews", ErrNotYours)
	case c.agent == "" && c.user.Role.Privilege() < auth.RoleAnalyst.Privilege():
		return WorkItem{}, fmt.Errorf("RequestReview: %w: needs the analyst role", ErrForbidden)
	case p.Status != StatusPending && p.Status != StatusChangesRequested:
		return WorkItem{}, fmt.Errorf("RequestReview: %w: only a proposal waiting for a decision can be reviewed", ErrWrongState)
	case assignee == p.Agent && assignee != "":
		return WorkItem{}, fmt.Errorf("RequestReview: %w", ErrOwnProposal)
	}
	in := NewWorkItem{
		Kind: KindReview, SubjectKind: SubjectProposal, SubjectID: p.ID, Assignee: assignee,
		Title: truncate("Second opinion: "+p.Plan, MaxTitleRunes), Instructions: question, excludeAgent: p.Agent,
	}
	if in, err = cleanWork(in); err != nil {
		return WorkItem{}, fmt.Errorf("RequestReview: %w", err)
	}
	by := ByPerson
	if c.agent != "" {
		by = ByAgent
	}
	now := s.now()
	w, err := s.repo.InsertWorkItem(ctx, in, by, c.name(), now.Add(WorkItemTTL), now, MaxOpenWorkItems)
	if err != nil {
		return WorkItem{}, fmt.Errorf("RequestReview: %w", err)
	}
	s.record(ctx, c, AuditWorkCreate, AuditTargetWork, w.ID, workDetails(w))
	return w, nil
}

// SubmitReview records an agent's second opinion on the proposal a review
// item it holds is about, and completes the item. The reviewer is never the
// proposer.
func (s *Service) SubmitReview(ctx context.Context, workItemID, verdict, notes string) (Review, error) {
	c, err := agentCaller(ctx, auth.RoleAnalyst)
	if err != nil {
		return Review{}, fmt.Errorf("SubmitReview: %w", err)
	}
	if verdict != VerdictAgree && verdict != VerdictDisagree && verdict != VerdictNeedsChanges {
		return Review{}, fmt.Errorf("SubmitReview: %w: verdict must be agree, disagree or needs_changes", ErrInvalid)
	}
	if notes, err = cleanText("notes", notes, true, MaxNotesRunes); err != nil {
		return Review{}, fmt.Errorf("SubmitReview: %w", err)
	}
	w, err := s.heldItem(ctx, c, workItemID)
	if err != nil {
		return Review{}, fmt.Errorf("SubmitReview: %w", err)
	}
	if w.Kind != KindReview {
		return Review{}, fmt.Errorf("SubmitReview: %w: this item is not a review request", ErrInvalid)
	}
	p, err := s.repo.GetProposal(ctx, w.SubjectID)
	if err != nil {
		return Review{}, fmt.Errorf("SubmitReview: %w", err)
	}
	if p.Agent == c.agent {
		return Review{}, fmt.Errorf("SubmitReview: %w", ErrOwnProposal)
	}
	if err := s.proposalInScope(ctx, c, p); err != nil {
		return Review{}, fmt.Errorf("SubmitReview: %w", err)
	}
	if p.Status != StatusPending && p.Status != StatusChangesRequested {
		return Review{}, fmt.Errorf("SubmitReview: %w: the proposal is %s; a review only counts before a person decides", ErrWrongState, p.Status)
	}
	now := s.now()
	rv, err := s.repo.InsertReview(ctx, Review{
		ProposalID: p.ID, Verdict: verdict, Notes: notes, Reviewer: c.name(), ReviewerKind: ByAgent, Agent: c.agent,
	}, w.ID, verdict+": "+truncate(notes, MaxResultRunes-32), now, MaxReviewsPerProposal)
	if err != nil {
		return Review{}, fmt.Errorf("SubmitReview: %w", err)
	}
	s.record(ctx, c, AuditReview, AuditTargetProp, p.ID, map[string]any{
		"proposal_id": p.ID, "work_item_id": w.ID, "verdict": verdict, auditDetailsAgent: c.agent,
	})
	return rv, nil
}

// heldItem loads a work item and requires that agent c holds its claim.
func (s *Service) heldItem(ctx context.Context, c caller, id string) (WorkItem, error) {
	if !validID(id) {
		return WorkItem{}, ErrNotFound
	}
	w, err := s.repo.GetWorkItem(ctx, id)
	if err != nil {
		return WorkItem{}, err
	}
	if w.EffectiveStatus(s.now()) != WorkClaimed || w.ClaimedBy != c.agent {
		return WorkItem{}, fmt.Errorf("%w: claim the item first", ErrWrongState)
	}
	return w, nil
}

// Queue is what the calling agent can work on: open items addressed to it or
// to any agent (review requests for others' proposals among them), the
// decisions on its proposals, and the items it holds. full reports that the
// read returned as many items as its limit, counted before the scope filter
// drops any, so more may exist even when fewer are returned.
func (s *Service) Queue(ctx context.Context, kinds []string, limit int) (items []WorkItem, full bool, err error) {
	c, err := agentCaller(ctx, auth.RoleViewer)
	if err != nil {
		return nil, false, fmt.Errorf("Queue: %w", err)
	}
	for _, k := range kinds {
		if !slices.Contains([]string{KindInvestigate, KindReview, KindProposalDecided}, k) {
			return nil, false, fmt.Errorf("Queue: %w: unknown kind %q", ErrInvalid, k)
		}
	}
	_, scoped := estatescope.From(ctx)
	limit = clampLimit(limit)
	items, err = s.repo.ListWorkForAgent(ctx, c.agent, kinds, scoped, s.now(), limit)
	if err != nil {
		return nil, false, fmt.Errorf("Queue: %w", err)
	}
	full = len(items) >= limit
	if !scoped {
		return items, full, nil
	}
	// A review item's title is the plan, so an account-limited agent sees one
	// only when the change runs in its accounts, however it was addressed.
	out := items[:0]
	for _, w := range items {
		err := s.reviewInScope(ctx, c, w)
		switch {
		case errors.Is(err, ErrNotFound):
			continue
		case err != nil:
			return nil, false, fmt.Errorf("Queue: %w", err)
		}
		out = append(out, w)
	}
	return out, full, nil
}

// reviewInScope is proposalInScope for the proposal a review item is about;
// any other item passes. A proposal gone from storage reads as absent.
func (s *Service) reviewInScope(ctx context.Context, c caller, w WorkItem) error {
	if w.Kind != KindReview {
		return nil
	}
	p, err := s.repo.GetProposal(ctx, w.SubjectID)
	if err != nil {
		return err
	}
	return s.proposalInScope(ctx, c, p)
}

// Claim takes a work item for LeaseTTL; claiming one already held renews the
// lease. Analysts and admins.
func (s *Service) Claim(ctx context.Context, id string) (WorkItem, error) {
	c, err := agentCaller(ctx, auth.RoleAnalyst)
	if err != nil {
		return WorkItem{}, fmt.Errorf("Claim: %w", err)
	}
	if !validID(id) {
		return WorkItem{}, fmt.Errorf("Claim: %w", ErrNotFound)
	}
	now := s.now()
	_, scoped := estatescope.From(ctx)
	if scoped {
		item, err := s.repo.GetWorkItem(ctx, id)
		if err != nil {
			return WorkItem{}, fmt.Errorf("Claim: %w", err)
		}
		if err := s.reviewInScope(ctx, c, item); err != nil {
			return WorkItem{}, fmt.Errorf("Claim: %w", err)
		}
	}
	w, err := s.repo.Claim(ctx, id, c.agent, scoped, now.Add(LeaseTTL), now)
	if err != nil {
		return WorkItem{}, fmt.Errorf("Claim: %w", err)
	}
	s.record(ctx, c, AuditWorkClaim, AuditTargetWork, w.ID, workDetails(w))
	return w, nil
}

// Complete finishes a held item with what the agent found or did.
func (s *Service) Complete(ctx context.Context, id, result string) (WorkItem, error) {
	c, err := agentCaller(ctx, auth.RoleAnalyst)
	if err != nil {
		return WorkItem{}, fmt.Errorf("Complete: %w", err)
	}
	if result, err = cleanText("result", result, true, MaxResultRunes); err != nil {
		return WorkItem{}, fmt.Errorf("Complete: %w", err)
	}
	held, err := s.heldItem(ctx, c, id)
	if err != nil {
		return WorkItem{}, fmt.Errorf("Complete: %w", err)
	}
	if held.Kind == KindReview {
		return WorkItem{}, fmt.Errorf("Complete: %w: finish a review with submit_review", ErrInvalid)
	}
	w, err := s.repo.Complete(ctx, id, c.agent, result, s.now())
	if err != nil {
		return WorkItem{}, fmt.Errorf("Complete: %w", err)
	}
	s.record(ctx, c, AuditWorkComplete, AuditTargetWork, w.ID, workDetails(w))
	return w, nil
}

// Release hands a held item back to the queue.
func (s *Service) Release(ctx context.Context, id string) (WorkItem, error) {
	c, err := agentCaller(ctx, auth.RoleAnalyst)
	if err != nil {
		return WorkItem{}, fmt.Errorf("Release: %w", err)
	}
	if !validID(id) {
		return WorkItem{}, fmt.Errorf("Release: %w", ErrNotFound)
	}
	w, err := s.repo.Release(ctx, id, c.agent)
	if err != nil {
		return WorkItem{}, fmt.Errorf("Release: %w", err)
	}
	s.record(ctx, c, AuditWorkRelease, AuditTargetWork, w.ID, workDetails(w))
	return w, nil
}

// WorkPage is one page of ListWork. Truncated says more items exist past
// it; NextCursor reads them, and is "" when nothing more exists.
type WorkPage struct {
	Items      []WorkItem
	Truncated  bool
	NextCursor string
}

// ListWork returns every work item, newest first: what people see. Any
// signed-in person.
func (s *Service) ListWork(ctx context.Context, statuses []string, after *PageCursor, limit int) (WorkPage, error) {
	if _, err := personCaller(ctx, auth.RoleViewer); err != nil {
		return WorkPage{}, fmt.Errorf("ListWork: %w", err)
	}
	for _, st := range statuses {
		if !slices.Contains([]string{WorkOpen, WorkClaimed, WorkDone, WorkCancelled}, st) {
			return WorkPage{}, fmt.Errorf("ListWork: %w: unknown status %q", ErrInvalid, st)
		}
	}
	limit = clampLimit(limit)
	rows, err := s.repo.ListWorkItems(ctx, statuses, after, limit+1)
	if err != nil {
		return WorkPage{}, fmt.Errorf("ListWork: %w", err)
	}
	var p WorkPage
	p.Items, p.Truncated, p.NextCursor = cutPage(rows, limit, workItemKey)
	return p, nil
}

// CancelWork withdraws an unfinished item. Admins on a session.
func (s *Service) CancelWork(ctx context.Context, id string) (WorkItem, error) {
	c, err := personCaller(ctx, auth.RoleAdmin)
	if err != nil {
		return WorkItem{}, fmt.Errorf("CancelWork: %w", err)
	}
	if !validID(id) {
		return WorkItem{}, fmt.Errorf("CancelWork: %w", ErrNotFound)
	}
	w, err := s.repo.Cancel(ctx, id, s.now())
	if err != nil {
		return WorkItem{}, fmt.Errorf("CancelWork: %w", err)
	}
	s.record(ctx, c, AuditWorkCancel, AuditTargetWork, w.ID, workDetails(w))
	return w, nil
}

func workDetails(w WorkItem) map[string]any {
	return map[string]any{
		"work_item_id": w.ID, "kind": w.Kind, auditDetailsStatus: w.Status, "subject_kind": w.SubjectKind,
		"subject_id": w.SubjectID, "assignee": w.Assignee, "claimed_by": w.ClaimedBy,
	}
}

// StaleExecutionAfter is how long a run may go without recording its result
// before it reads as outcome_unknown: longer than any executor call.
const StaleExecutionAfter = time.Hour

// SweepStaleExecutions records runs cut off mid-flight (the process died
// between the start and the result) as outcome_unknown, so the proposal no
// longer reads as executing forever and a person checks the resource.
func (s *Service) SweepStaleExecutions(ctx context.Context) error {
	now := s.now()
	ids, err := s.repo.MarkStaleExecutions(ctx, now.Add(-StaleExecutionAfter), now)
	if err != nil {
		return fmt.Errorf("SweepStaleExecutions: %w", err)
	}
	system := caller{user: auth.User{ID: AuditActorSystem}}
	for _, id := range ids {
		log.FromContext(ctx).Warn().Str("proposal_id", id).Msg("agentwork: a run was cut off before its result was recorded; its outcome is unknown")
		s.record(ctx, system, AuditExecuteSwept, AuditTargetProp, id, map[string]any{
			"proposal_id": id, "outcome": StatusOutcomeUnknown, "started_before": now.Add(-StaleExecutionAfter).UTC().Format(time.RFC3339),
		})
	}
	return nil
}
