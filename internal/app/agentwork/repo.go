package agentwork

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// PGRepo implements Repo on Postgres.
type PGRepo struct {
	pool *pgxpool.Pool
	q    *sqlcgen.Queries
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{pool: pool, q: sqlcgen.New(pool)} }

// inTx runs fn in one transaction under the agent-work lock, so the caps it
// counts against hold under concurrent calls.
func (r *PGRepo) inTx(ctx context.Context, op string, fn func(q *sqlcgen.Queries) error) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%s: begin: %w", op, err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after a successful commit
	q := r.q.WithTx(tx)
	if err := q.LockAgentWork(ctx); err != nil {
		return fmt.Errorf("%s: lock: %w", op, err)
	}
	if err := fn(q); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%s: commit: %w", op, err)
	}
	return nil
}

func insertProposalParams(p Proposal, now time.Time) (sqlcgen.InsertAgentProposalParams, error) {
	params, err := json.Marshal(p.Params)
	if err != nil {
		return sqlcgen.InsertAgentProposalParams{}, fmt.Errorf("encode params: %w", err)
	}
	return sqlcgen.InsertAgentProposalParams{
		ID: p.ID, RootID: p.RootID, Revision: int32(p.Revision), SupersedesID: optUUID(p.SupersedesID), Kind: p.Kind,
		FindingID: p.FindingID, WorkItemID: optUUID(p.WorkItemID), ConnectorID: p.ConnectorID,
		Action: p.Action, Params: params, Plan: p.Plan, PlanHash: p.PlanHash, Destructive: p.Destructive,
		Rationale: p.Rationale, Agent: p.Agent, ProposedByUserID: p.ProposedByUserID, ProposedBy: p.ProposedBy,
		Now: now,
	}, nil
}

// InsertProposal stores a first revision unless its agent already has
// maxOpen open proposals (ErrTooMany).
func (r *PGRepo) InsertProposal(ctx context.Context, p Proposal, now time.Time, maxOpen int) (Proposal, error) {
	var out Proposal
	err := r.inTx(ctx, "InsertProposal", func(q *sqlcgen.Queries) error {
		n, err := q.CountOpenAgentProposals(ctx, sqlcgen.CountOpenAgentProposalsParams{Agent: p.Agent, Now: now})
		if err != nil {
			return fmt.Errorf("InsertProposal: count: %w", err)
		}
		if n >= int64(maxOpen) {
			return fmt.Errorf("%w: this agent has %d open proposals", ErrTooMany, n)
		}
		args, err := insertProposalParams(p, now)
		if err != nil {
			return fmt.Errorf("InsertProposal: %w", err)
		}
		row, err := q.InsertAgentProposal(ctx, args)
		if err != nil {
			return fmt.Errorf("InsertProposal: %w", err)
		}
		out, err = toProposal(row)
		return err
	})
	return out, err
}

// InsertRevision supersedes old and stores next in one transaction, and
// cancels the review requests open on old. ErrWrongState when old is no
// longer open.
func (r *PGRepo) InsertRevision(ctx context.Context, oldID string, next Proposal, now time.Time) (Proposal, error) {
	var out Proposal
	err := r.inTx(ctx, "InsertRevision", func(q *sqlcgen.Queries) error {
		if _, err := q.CloseAgentProposal(ctx, sqlcgen.CloseAgentProposalParams{ID: oldID, Status: StatusSuperseded, Now: now}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("%w: the proposal is no longer open to revision", ErrWrongState)
			}
			return fmt.Errorf("InsertRevision: close: %w", err)
		}
		if err := q.CancelAgentWorkForSubject(ctx, sqlcgen.CancelAgentWorkForSubjectParams{
			SubjectKind: SubjectProposal, SubjectID: oldID, Kind: KindReview, Now: now,
		}); err != nil {
			return fmt.Errorf("InsertRevision: cancel reviews: %w", err)
		}
		args, err := insertProposalParams(next, now)
		if err != nil {
			return fmt.Errorf("InsertRevision: %w", err)
		}
		row, err := q.InsertAgentProposal(ctx, args)
		if err != nil {
			return fmt.Errorf("InsertRevision: %w", err)
		}
		out, err = toProposal(row)
		return err
	})
	return out, err
}

// Withdraw closes an open proposal at its agent's request and cancels its
// open review requests.
func (r *PGRepo) Withdraw(ctx context.Context, id string, now time.Time) (Proposal, error) {
	var out Proposal
	err := r.inTx(ctx, "Withdraw", func(q *sqlcgen.Queries) error {
		row, err := q.CloseAgentProposal(ctx, sqlcgen.CloseAgentProposalParams{ID: id, Status: StatusWithdrawn, Now: now})
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: the proposal is no longer open", ErrWrongState)
		}
		if err != nil {
			return fmt.Errorf("Withdraw: %w", err)
		}
		if err := q.CancelAgentWorkForSubject(ctx, sqlcgen.CancelAgentWorkForSubjectParams{
			SubjectKind: SubjectProposal, SubjectID: id, Kind: KindReview, Now: now,
		}); err != nil {
			return fmt.Errorf("Withdraw: cancel reviews: %w", err)
		}
		out, err = toProposal(row)
		return err
	})
	return out, err
}

// Decision is a person's decision on a pending proposal.
type Decision struct {
	Status            string
	DecidedByUserID   string
	DecidedBy         string
	Reason            string
	ApproverAuthority int64
	ApprovalExpiresAt time.Time
}

// Decide records d on a pending proposal and queues the decision for the
// proposing agent in the same transaction. ErrWrongState when the proposal is
// not pending.
func (r *PGRepo) Decide(ctx context.Context, id string, d Decision, notice NewWorkItem, noticeExpires, now time.Time) (Proposal, error) {
	var out Proposal
	err := r.inTx(ctx, "Decide", func(q *sqlcgen.Queries) error {
		args := sqlcgen.DecideAgentProposalParams{
			ID: id, Status: d.Status, DecidedByUserID: optUUID(d.DecidedByUserID), DecidedBy: d.DecidedBy,
			DecisionReason: d.Reason, Now: now,
		}
		if d.Status == StatusApproved {
			args.ApproverAuthority = pgtype.Int8{Int64: d.ApproverAuthority, Valid: true}
			args.ApprovalExpiresAt = pgtype.Timestamptz{Time: d.ApprovalExpiresAt, Valid: true}
		}
		row, err := q.DecideAgentProposal(ctx, args)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: only a pending proposal can be decided", ErrWrongState)
		}
		if err != nil {
			return fmt.Errorf("Decide: %w", err)
		}
		if d.Status != StatusApproved {
			if err := q.CancelAgentWorkForSubject(ctx, sqlcgen.CancelAgentWorkForSubjectParams{
				SubjectKind: SubjectProposal, SubjectID: id, Kind: KindReview, Now: now,
			}); err != nil {
				return fmt.Errorf("Decide: cancel reviews: %w", err)
			}
		}
		if _, err := q.InsertAgentWorkItem(ctx, workItemParams(notice, BySystem, d.DecidedBy, noticeExpires, now)); err != nil {
			return fmt.Errorf("Decide: notify: %w", err)
		}
		out, err = toProposal(row)
		return err
	})
	return out, err
}

func (r *PGRepo) GetProposal(ctx context.Context, id string) (Proposal, error) {
	row, err := r.q.GetAgentProposal(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Proposal{}, ErrNotFound
	}
	if err != nil {
		return Proposal{}, fmt.Errorf("GetProposal: %w", err)
	}
	p, err := toProposal(row)
	if err != nil {
		return Proposal{}, err
	}
	reviews, err := r.q.ListAgentProposalReviews(ctx, id)
	if err != nil {
		return Proposal{}, fmt.Errorf("GetProposal: reviews: %w", err)
	}
	for _, rv := range reviews {
		p.Reviews = append(p.Reviews, toReview(rv))
	}
	return p, nil
}

// ProposalFilter narrows ListProposals. Empty fields match everything;
// After resumes a listing after a page's last row.
type ProposalFilter struct {
	Statuses  []string
	Agent     string
	FindingID string
	After     *PageCursor
	Limit     int
}

// cursorParams are a cursor's query arguments; nil is the first page.
func cursorParams(after *PageCursor) (pgtype.Timestamptz, pgtype.UUID, error) {
	var ts pgtype.Timestamptz
	var id pgtype.UUID
	if after == nil {
		return ts, id, nil
	}
	ts = pgtype.Timestamptz{Time: after.CreatedAt, Valid: true}
	if err := id.Scan(after.ID); err != nil {
		return ts, id, fmt.Errorf("%w: cursor is not one a listing returned", ErrInvalid)
	}
	return ts, id, nil
}

// ListProposals returns up to f.Limit proposals, newest first, each with its
// reviews: one read for the page, one for every review on it.
func (r *PGRepo) ListProposals(ctx context.Context, f ProposalFilter) ([]Proposal, error) {
	ts, id, err := cursorParams(f.After)
	if err != nil {
		return nil, fmt.Errorf("ListProposals: %w", err)
	}
	rows, err := r.q.ListAgentProposals(ctx, sqlcgen.ListAgentProposalsParams{
		Statuses: nonNil(f.Statuses), Agent: f.Agent, FindingID: f.FindingID, CursorTs: ts, CursorID: id, Lim: int32(f.Limit),
	})
	if err != nil {
		return nil, fmt.Errorf("ListProposals: %w", err)
	}
	out := make([]Proposal, 0, len(rows))
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		p, err := toProposal(row)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
		ids = append(ids, p.ID)
	}
	if len(ids) == 0 {
		return out, nil
	}
	reviews, err := r.q.ListAgentProposalReviewsFor(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("ListProposals: reviews: %w", err)
	}
	byProposal := map[string][]Review{}
	for _, rv := range reviews {
		byProposal[rv.ProposalID] = append(byProposal[rv.ProposalID], toReview(rv))
	}
	for i := range out {
		out[i].Reviews = byProposal[out[i].ID]
	}
	return out, nil
}

// ExecutedSince lists the cloud actions that ran after since, newest execution
// first. A code_fix proposal runs nothing and is never listed.
func (r *PGRepo) ExecutedSince(ctx context.Context, since time.Time, limit int) ([]Proposal, error) {
	rows, err := r.q.ListExecutedAgentProposals(ctx, sqlcgen.ListExecutedAgentProposalsParams{Since: since, Lim: int32(limit)})
	if err != nil {
		return nil, fmt.Errorf("ExecutedSince: %w", err)
	}
	out := make([]Proposal, 0, len(rows))
	for _, row := range rows {
		p, err := toProposal(row)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// StartExecution moves an approved, unexpired proposal to executing, for
// exactly one caller. ErrWrongState otherwise.
func (r *PGRepo) StartExecution(ctx context.Context, id string, now time.Time) (Proposal, error) {
	row, err := r.q.StartAgentProposalExecution(ctx, sqlcgen.StartAgentProposalExecutionParams{ID: id, Now: now})
	if errors.Is(err, pgx.ErrNoRows) {
		return Proposal{}, fmt.Errorf("%w: only an approved proposal whose approval still counts can run, once", ErrWrongState)
	}
	if err != nil {
		return Proposal{}, fmt.Errorf("StartExecution: %w", err)
	}
	return toProposal(row)
}

// FinishExecution records a run's outcome on an executing proposal.
func (r *PGRepo) FinishExecution(ctx context.Context, id, status, detail, execErr string, now time.Time) (Proposal, error) {
	row, err := r.q.FinishAgentProposalExecution(ctx, sqlcgen.FinishAgentProposalExecutionParams{
		ID: id, Status: status, ExecutionDetail: detail, ExecutionError: execErr, Now: now,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Proposal{}, fmt.Errorf("%w: the proposal is not executing", ErrWrongState)
	}
	if err != nil {
		return Proposal{}, fmt.Errorf("FinishExecution: %w", err)
	}
	return toProposal(row)
}

// InsertReview stores a second opinion unless the revision already has max.
// InsertReview completes the review item the reviewer holds and stores its
// review in one transaction, so one claim yields one review; ErrWrongState
// when the reviewer no longer holds the item.
func (r *PGRepo) InsertReview(ctx context.Context, rv Review, itemID, result string, now time.Time, max int) (Review, error) {
	var out Review
	err := r.inTx(ctx, "InsertReview", func(q *sqlcgen.Queries) error {
		_, err := q.CompleteAgentWorkItem(ctx, sqlcgen.CompleteAgentWorkItemParams{ID: itemID, Agent: rv.Agent, Result: result, Now: now})
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: claim the item first; a claim lasts %s", ErrWrongState, LeaseTTL)
		}
		if err != nil {
			return fmt.Errorf("InsertReview: complete: %w", err)
		}
		n, err := q.CountAgentProposalReviews(ctx, rv.ProposalID)
		if err != nil {
			return fmt.Errorf("InsertReview: count: %w", err)
		}
		if n >= int64(max) {
			return fmt.Errorf("%w: this proposal already has %d reviews", ErrTooMany, n)
		}
		row, err := q.InsertAgentProposalReview(ctx, sqlcgen.InsertAgentProposalReviewParams{
			ProposalID: rv.ProposalID, Verdict: rv.Verdict, Notes: rv.Notes, Reviewer: rv.Reviewer,
			ReviewerKind: rv.ReviewerKind, Agent: rv.Agent, Now: now,
		})
		if err != nil {
			return fmt.Errorf("InsertReview: %w", err)
		}
		out = toReview(row)
		return nil
	})
	return out, err
}

func workItemParams(w NewWorkItem, byKind, by string, expires, now time.Time) sqlcgen.InsertAgentWorkItemParams {
	return sqlcgen.InsertAgentWorkItemParams{
		Kind: w.Kind, SubjectKind: w.SubjectKind, SubjectID: w.SubjectID, Title: w.Title,
		Instructions: w.Instructions, Assignee: w.Assignee, ExcludeAgent: w.excludeAgent,
		CreatedBy: by, CreatedByKind: byKind, Now: now, ExpiresAt: expires,
	}
}

// InsertWorkItem queues w unless maxOpen items are open (ErrTooMany).
func (r *PGRepo) InsertWorkItem(ctx context.Context, w NewWorkItem, byKind, by string, expires, now time.Time, maxOpen int) (WorkItem, error) {
	var out WorkItem
	err := r.inTx(ctx, "InsertWorkItem", func(q *sqlcgen.Queries) error {
		n, err := q.CountOpenAgentWorkItems(ctx, now)
		if err != nil {
			return fmt.Errorf("InsertWorkItem: count: %w", err)
		}
		if n >= int64(maxOpen) {
			return fmt.Errorf("%w: the agent queue has %d open items", ErrTooMany, n)
		}
		if w.Kind == KindReview {
			open, err := q.CountOpenReviewRequests(ctx, sqlcgen.CountOpenReviewRequestsParams{SubjectID: w.SubjectID, Now: now})
			if err != nil {
				return fmt.Errorf("InsertWorkItem: count reviews: %w", err)
			}
			if open >= MaxOpenReviewRequests {
				return fmt.Errorf("%w: this proposal already has %d open review requests", ErrTooMany, open)
			}
		}
		row, err := q.InsertAgentWorkItem(ctx, workItemParams(w, byKind, by, expires, now))
		if err != nil {
			return fmt.Errorf("InsertWorkItem: %w", err)
		}
		out = toWorkItem(row)
		return nil
	})
	return out, err
}

func (r *PGRepo) GetWorkItem(ctx context.Context, id string) (WorkItem, error) {
	row, err := r.q.GetAgentWorkItem(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return WorkItem{}, ErrNotFound
	}
	if err != nil {
		return WorkItem{}, fmt.Errorf("GetWorkItem: %w", err)
	}
	return toWorkItem(row), nil
}

func (r *PGRepo) ListWorkForAgent(ctx context.Context, agent string, kinds []string, assignedOnly bool, now time.Time, limit int) ([]WorkItem, error) {
	rows, err := r.q.ListAgentWorkForAgent(ctx, sqlcgen.ListAgentWorkForAgentParams{
		Agent: agent, AssignedOnly: assignedOnly, Kinds: nonNil(kinds), Now: now, Lim: int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("ListWorkForAgent: %w", err)
	}
	return toWorkItems(rows), nil
}

// ListWorkItems returns up to limit items, newest first, after the cursor
// when one is given.
func (r *PGRepo) ListWorkItems(ctx context.Context, statuses []string, after *PageCursor, limit int) ([]WorkItem, error) {
	ts, id, err := cursorParams(after)
	if err != nil {
		return nil, fmt.Errorf("ListWorkItems: %w", err)
	}
	rows, err := r.q.ListAgentWorkItems(ctx, sqlcgen.ListAgentWorkItemsParams{Statuses: nonNil(statuses), CursorTs: ts, CursorID: id, Lim: int32(limit)})
	if err != nil {
		return nil, fmt.Errorf("ListWorkItems: %w", err)
	}
	return toWorkItems(rows), nil
}

// Claim takes an item for agent until lease. ErrWrongState when the item is
// not claimable by it.
func (r *PGRepo) Claim(ctx context.Context, id, agent string, assignedOnly bool, lease, now time.Time) (WorkItem, error) {
	row, err := r.q.ClaimAgentWorkItem(ctx, sqlcgen.ClaimAgentWorkItemParams{
		ID: id, Agent: agent, AssignedOnly: assignedOnly, Now: now, LeaseUntil: lease,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return WorkItem{}, fmt.Errorf("%w: the item is not open to this agent, or another agent holds it", ErrWrongState)
	}
	if err != nil {
		return WorkItem{}, fmt.Errorf("Claim: %w", err)
	}
	return toWorkItem(row), nil
}

// Complete finishes an item agent holds. ErrWrongState when it does not hold
// it, or its lease ran out.
func (r *PGRepo) Complete(ctx context.Context, id, agent, result string, now time.Time) (WorkItem, error) {
	row, err := r.q.CompleteAgentWorkItem(ctx, sqlcgen.CompleteAgentWorkItemParams{ID: id, Agent: agent, Result: result, Now: now})
	if errors.Is(err, pgx.ErrNoRows) {
		return WorkItem{}, fmt.Errorf("%w: claim the item first; a claim lasts %s", ErrWrongState, LeaseTTL)
	}
	if err != nil {
		return WorkItem{}, fmt.Errorf("Complete: %w", err)
	}
	return toWorkItem(row), nil
}

func (r *PGRepo) Release(ctx context.Context, id, agent string) (WorkItem, error) {
	row, err := r.q.ReleaseAgentWorkItem(ctx, sqlcgen.ReleaseAgentWorkItemParams{ID: id, Agent: agent})
	if errors.Is(err, pgx.ErrNoRows) {
		return WorkItem{}, fmt.Errorf("%w: this agent does not hold the item", ErrWrongState)
	}
	if err != nil {
		return WorkItem{}, fmt.Errorf("Release: %w", err)
	}
	return toWorkItem(row), nil
}

func (r *PGRepo) Cancel(ctx context.Context, id string, now time.Time) (WorkItem, error) {
	row, err := r.q.CancelAgentWorkItem(ctx, sqlcgen.CancelAgentWorkItemParams{ID: id, Now: now})
	if errors.Is(err, pgx.ErrNoRows) {
		return WorkItem{}, fmt.Errorf("%w: the item is already finished", ErrWrongState)
	}
	if err != nil {
		return WorkItem{}, fmt.Errorf("Cancel: %w", err)
	}
	return toWorkItem(row), nil
}

func toProposal(row sqlcgen.AgentProposal) (Proposal, error) {
	var params map[string]string
	if err := json.Unmarshal(row.Params, &params); err != nil {
		return Proposal{}, fmt.Errorf("toProposal: params: %w", err)
	}
	return Proposal{
		Kind: row.Kind, ID: row.ID, RootID: row.RootID, Revision: int(row.Revision), SupersedesID: uuidString(row.SupersedesID),
		Status: row.Status, FindingID: row.FindingID, WorkItemID: uuidString(row.WorkItemID),
		ConnectorID: row.ConnectorID, Action: row.Action, Params: params, Plan: row.Plan, PlanHash: row.PlanHash,
		Destructive: row.Destructive, Rationale: row.Rationale, Agent: row.Agent,
		ProposedByUserID: row.ProposedByUserID, ProposedBy: row.ProposedBy,
		CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt,
		DecidedByUserID: uuidString(row.DecidedByUserID), DecidedBy: row.DecidedBy, DecidedAt: row.DecidedAt.Time,
		DecisionReason: row.DecisionReason, ApproverAuthority: row.ApproverAuthority.Int64,
		ApprovalExpiresAt: row.ApprovalExpiresAt.Time, ExecutedAt: row.ExecutedAt.Time,
		ExecutionDetail: row.ExecutionDetail, ExecutionError: row.ExecutionError,
	}, nil
}

func toReview(row sqlcgen.AgentProposalReview) Review {
	return Review{
		ID: row.ID, ProposalID: row.ProposalID, Verdict: row.Verdict, Notes: row.Notes,
		Reviewer: row.Reviewer, ReviewerKind: row.ReviewerKind, Agent: row.Agent, CreatedAt: row.CreatedAt,
	}
}

func toWorkItem(row sqlcgen.AgentWorkItem) WorkItem {
	return WorkItem{
		ID: row.ID, Kind: row.Kind, Status: row.Status, SubjectKind: row.SubjectKind, SubjectID: row.SubjectID,
		Title: row.Title, Instructions: row.Instructions, Assignee: row.Assignee, ExcludeAgent: row.ExcludeAgent,
		CreatedBy: row.CreatedBy, CreatedByKind: row.CreatedByKind, CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt,
		ClaimedBy: row.ClaimedBy, ClaimedAt: row.ClaimedAt.Time, LeaseUntil: row.LeaseUntil.Time,
		CompletedAt: row.CompletedAt.Time, Result: row.Result,
	}
}

func toWorkItems(rows []sqlcgen.AgentWorkItem) []WorkItem {
	out := make([]WorkItem, len(rows))
	for i, row := range rows {
		out[i] = toWorkItem(row)
	}
	return out
}

func optUUID(s string) pgtype.UUID {
	var u pgtype.UUID
	if s == "" {
		return u
	}
	if err := u.Scan(s); err != nil {
		return pgtype.UUID{}
	}
	return u
}

func uuidString(u pgtype.UUID) string {
	if !u.Valid {
		return ""
	}
	v, err := u.Value()
	if err != nil || v == nil {
		return ""
	}
	s, _ := v.(string)
	return s
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// insertAudit appends to the shared audit trail, in the column order every
// other writer uses.
const insertAudit = `INSERT INTO audit_events (id, ts, actor, action, target_type, target_id, details)`

const auditWriteTimeout = 5 * time.Second

// CHAuditRepo persists agent-work audit events in ClickHouse.
type CHAuditRepo struct{ ch *db.CH }

func NewCHAuditRepo(ch *db.CH) *CHAuditRepo { return &CHAuditRepo{ch: ch} }

// RecordAudit appends one audit event. The state change is already committed,
// so a cancelled request does not drop the row.
func (r *CHAuditRepo) RecordAudit(ctx context.Context, e AuditEvent) error {
	id := dbutil.DeterministicID(e.TargetID, e.Action, e.Actor, e.TS.Format(time.RFC3339Nano), e.Details)
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()
	if err := r.ch.Batch(writeCtx, insertAudit, func(b driver.Batch) error {
		return b.Append(id, e.TS, e.Actor, e.Action, e.TargetType, e.TargetID, e.Details)
	}); err != nil {
		return fmt.Errorf("RecordAudit: %w", err)
	}
	return nil
}

// MarkStaleExecutions moves runs started before startedBefore that never
// recorded a result to outcome_unknown, and returns their ids.
func (r *PGRepo) MarkStaleExecutions(ctx context.Context, startedBefore, now time.Time) ([]string, error) {
	ids, err := r.q.MarkStaleAgentExecutions(ctx, sqlcgen.MarkStaleAgentExecutionsParams{StartedBefore: startedBefore, Now: now})
	if err != nil {
		return nil, fmt.Errorf("MarkStaleExecutions: %w", err)
	}
	return ids, nil
}
