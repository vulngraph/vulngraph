package mcp

// The agent-work tools (ADR 104): an agent proposes fixes, revises them,
// asks other agents for second opinions, works its queue, and carries out a
// fix a person approved. execute_proposal is the only tool here that reaches a
// cloud account, and it runs nothing a person did not approve: the executor
// checks the stored approval before any call (executor.ExecuteApproved).

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/executor"
)

// AgentWork is the agent queue and proposals. agentwork.Service implements it.
type AgentWork interface {
	Propose(ctx context.Context, in agentwork.NewProposal) (agentwork.Proposal, error)
	Revise(ctx context.Context, id string, in agentwork.NewProposal) (agentwork.Proposal, error)
	Withdraw(ctx context.Context, id string) (agentwork.Proposal, error)
	Get(ctx context.Context, id string) (agentwork.Proposal, error)
	List(ctx context.Context, f agentwork.ProposalFilter, mine bool) (agentwork.ProposalPage, error)
	RequestReview(ctx context.Context, proposalID, question, assignee string) (agentwork.WorkItem, error)
	SubmitReview(ctx context.Context, workItemID, verdict, notes string) (agentwork.Review, error)
	Queue(ctx context.Context, kinds []string, limit int) ([]agentwork.WorkItem, bool, error)
	Claim(ctx context.Context, id string) (agentwork.WorkItem, error)
	Complete(ctx context.Context, id, result string) (agentwork.WorkItem, error)
	Release(ctx context.Context, id string) (agentwork.WorkItem, error)
	Execute(ctx context.Context, id string, run agentwork.RunFunc) (agentwork.Proposal, executor.ExecutionResult, error)
}

// ApprovedExecutor runs a change on a person's stored approval.
// *executor.Service implements it.
type ApprovedExecutor interface {
	ExecuteApproved(ctx context.Context, req executor.ExecutionRequest, a executor.StoredApproval) (executor.ExecutionResult, error)
}

// errAgentRefused carries an agent-work refusal to the client as forbidden,
// with its reason.
var errAgentRefused = errors.New("refused")

// agentWorkError maps the service's errors: what the agent can fix by changing
// its call is invalid params, what its credential may not do is forbidden.
func agentWorkError(tool string, err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if i := strings.LastIndex(msg, "agentwork: "); i >= 0 {
		msg = msg[i+len("agentwork: "):]
	}
	for _, e := range []error{agentwork.ErrForbidden, agentwork.ErrNeedsAgent, agentwork.ErrNeedsPerson, agentwork.ErrNotYours, agentwork.ErrOwnProposal} {
		if errors.Is(err, e) {
			return fmt.Errorf("%w: %s", errAgentRefused, msg)
		}
	}
	for _, e := range []error{agentwork.ErrInvalid, agentwork.ErrNotFound, agentwork.ErrWrongState, agentwork.ErrTooMany, agentwork.ErrNotRunnable} {
		if errors.Is(err, e) {
			return fmt.Errorf("%w: %s", errInvalidParams, msg)
		}
	}
	return fmt.Errorf("%s: %w", tool, err)
}

func paramsArg(args map[string]any) map[string]string {
	raw, ok := args["params"].(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

func strArg(args map[string]any, key string) string {
	s, _ := args[key].(string)
	return s
}

func strListArg(args map[string]any, key string) []string {
	raw, _ := args[key].([]any)
	var out []string
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

var paramsProp = map[string]any{
	"type": "object", "additionalProperties": map[string]any{"type": "string"},
	"description": "the action's params, as for execute_action",
}

func strListProp(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}

// proposalView is what the tools return for a proposal.
func proposalView(p agentwork.Proposal) map[string]any {
	reviews := make([]map[string]any, len(p.Reviews))
	for i, r := range p.Reviews {
		reviews[i] = map[string]any{"verdict": r.Verdict, "notes": r.Notes, "reviewer": r.Reviewer, "reviewer_kind": r.ReviewerKind, "created_at": r.CreatedAt}
	}
	out := map[string]any{
		"id": p.ID, "kind": p.Kind, "root_id": p.RootID, "revision": p.Revision, "status": p.EffectiveStatus(time.Now()),
		"connector_id": p.ConnectorID, "action": p.Action, "params": p.Params, "plan": p.Plan,
		"destructive": p.Destructive, "rationale": p.Rationale, "finding_id": p.FindingID, "work_item_id": p.WorkItemID,
		"proposed_by": p.ProposedBy, "created_at": p.CreatedAt, "reviews": reviews,
		"decided_by": p.DecidedBy, "decision_reason": p.DecisionReason,
	}
	if !p.DecidedAt.IsZero() {
		out["decided_at"] = p.DecidedAt
	}
	if !p.ApprovalExpiresAt.IsZero() {
		out["approval_expires_at"] = p.ApprovalExpiresAt
	}
	if p.SupersedesID != "" {
		out["supersedes_id"] = p.SupersedesID
	}
	if !p.ExecutedAt.IsZero() {
		out["executed_at"], out["execution_detail"], out["execution_error"] = p.ExecutedAt, p.ExecutionDetail, p.ExecutionError
	}
	return out
}

func workView(w agentwork.WorkItem) map[string]any {
	out := map[string]any{
		"id": w.ID, "kind": w.Kind, "status": w.EffectiveStatus(time.Now()), "subject_kind": w.SubjectKind,
		"subject_id": w.SubjectID, "title": w.Title, "instructions": w.Instructions, "created_by": w.CreatedBy,
		"created_at": w.CreatedAt, "expires_at": w.ExpiresAt,
	}
	if w.ClaimedBy != "" {
		out["lease_until"] = w.LeaseUntil
	}
	if w.Result != "" {
		out["result"] = w.Result
	}
	return out
}

// limitedList is the list envelope of a tool that reads at most limit rows
// and takes no cursor: items, and truncated when the read reached its limit
// (full, counted before any scope filter), so more may exist (narrow the
// call to read them).
func limitedList(items []map[string]any, full bool) map[string]any {
	return map[string]any{"items": items, "returned": len(items), "truncated": full}
}

func workViews(items []agentwork.WorkItem) []map[string]any {
	out := make([]map[string]any, len(items))
	for i, w := range items {
		out[i] = workView(w)
	}
	return out
}

// WithAgentWork registers the agent-work tools. exec runs approved proposals;
// nil leaves execute_proposal out.
func (h *Handler) WithAgentWork(work AgentWork, exec ApprovedExecutor) *Handler {
	h.register(tool{
		Name:        "propose_fix",
		Annotations: annWrite,
		Description: "Propose a cloud fix for a person to decide, instead of running it. Same connector_id, action and params as " +
			"execute_action; the executor resolves them first, so a fix that could not run is refused with the reason. A person " +
			"approves, denies or asks for changes in Vulngraph; the decision arrives in get_agent_queue. Investigate first " +
			"(investigate_resource, get_finding_context) and say why in rationale. Admin credentials only.",
		InputSchema: objSchema(map[string]any{
			"connector_id": strProp("the connector to run the fix on"),
			"action":       strProp("one of the execute_action actions"),
			"params":       paramsProp,
			"rationale":    strProp("why this fix, and what you checked"),
			"finding_id":   strProp("the finding it fixes, if any"),
			"work_item_id": strProp("the investigate work item it answers, if any"),
		}, "connector_id", "action", "params", "rationale"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			p, err := work.Propose(ctx, agentwork.NewProposal{
				ConnectorID: strArg(args, "connector_id"), Action: strArg(args, "action"), Params: paramsArg(args),
				Rationale: strArg(args, "rationale"), FindingID: strArg(args, "finding_id"), WorkItemID: strArg(args, "work_item_id"),
			})
			if err != nil {
				return nil, agentWorkError("propose_fix", err)
			}
			return proposalView(p), nil
		},
	})
	h.register(tool{
		Name:        "revise_proposal",
		Annotations: annDestructiveWrite,
		Description: "Replace one of your open proposals (pending, approved or changes_requested) with a new revision, for " +
			"example after a person asked for changes or a reviewer disagreed. Any approval of the old one is void and it " +
			"needs a new decision. Omitted fields are kept from the old revision; rationale is required.",
		InputSchema: objSchema(map[string]any{
			"proposal_id":  strProp("the proposal to revise"),
			"connector_id": strProp("a different connector, if any"),
			"action":       strProp("a different action, if any"),
			"params":       paramsProp,
			"rationale":    strProp("what changed and why"),
		}, "proposal_id", "rationale"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			p, err := work.Revise(ctx, strArg(args, "proposal_id"), agentwork.NewProposal{
				ConnectorID: strArg(args, "connector_id"), Action: strArg(args, "action"), Params: paramsArg(args),
				Rationale: strArg(args, "rationale"),
			})
			if err != nil {
				return nil, agentWorkError("revise_proposal", err)
			}
			return proposalView(p), nil
		},
	})
	h.register(tool{
		Name:        "withdraw_proposal",
		Annotations: annDestructiveWrite,
		Description: "Withdraw one of your open proposals.",
		InputSchema: objSchema(map[string]any{"proposal_id": strProp("the proposal to withdraw")}, "proposal_id"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			p, err := work.Withdraw(ctx, strArg(args, "proposal_id"))
			if err != nil {
				return nil, agentWorkError("withdraw_proposal", err)
			}
			return proposalView(p), nil
		},
	})
	h.register(tool{
		Name:        "get_proposal",
		Annotations: annRead,
		Description: "One proposal with its plan, status, the person's decision and every second opinion on it.",
		InputSchema: objSchema(map[string]any{"proposal_id": strProp("the proposal id")}, "proposal_id"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			p, err := work.Get(ctx, strArg(args, "proposal_id"))
			if err != nil {
				return nil, agentWorkError("get_proposal", err)
			}
			return proposalView(p), nil
		},
	})
	h.register(tool{
		Name:        "list_my_proposals",
		Annotations: annRead,
		Description: "Your proposals, newest first, optionally by status (pending, approved, denied, changes_requested, superseded, withdrawn, executing, executed, failed, outcome_unknown), as {items, returned, truncated}: " +
			"truncated true means the read reached limit, so more may exist; narrow by status to read them.",
		InputSchema: objSchema(map[string]any{
			"statuses": strListProp("statuses to include; empty is all"),
			"limit":    intProp(fmt.Sprintf("at most this many (1-%d, default %d; outside that is refused)", agentwork.MaxListLimit, agentwork.MaxListLimit)),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			limit, err := limitArg(args, agentwork.MaxListLimit, agentwork.MaxListLimit)
			if err != nil {
				return nil, fmt.Errorf("list_my_proposals: %w", err)
			}
			page, err := work.List(ctx, agentwork.ProposalFilter{Statuses: strListArg(args, "statuses"), Limit: limit}, true)
			if err != nil {
				return nil, agentWorkError("list_my_proposals", err)
			}
			out := make([]map[string]any, len(page.Items))
			for i, p := range page.Items {
				out[i] = proposalView(p)
			}
			return limitedList(out, page.Truncated), nil
		},
	})
	h.register(tool{
		Name:        "request_second_opinion",
		Annotations: annWrite,
		Description: "Ask other agents to review one of your proposals before a person decides it. It goes to the queue as a " +
			"review item any other agent can take, or to one agent if assignee names it (identity:<id>, oauth:<grant id> or key:<id>), for " +
			"example a Claude or Codex agent connected to this endpoint. Their verdict and notes appear on the proposal.",
		InputSchema: objSchema(map[string]any{
			"proposal_id": strProp("your proposal"),
			"question":    strProp("what you want the reviewer to check"),
			"assignee":    strProp("one agent to ask, if any"),
		}, "proposal_id", "question"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			w, err := work.RequestReview(ctx, strArg(args, "proposal_id"), strArg(args, "question"), strArg(args, "assignee"))
			if err != nil {
				return nil, agentWorkError("request_second_opinion", err)
			}
			return workView(w), nil
		},
	})
	h.register(tool{
		Name:        "submit_review",
		Annotations: annDestructiveWrite,
		Description: "Give your second opinion on the proposal a review item you claimed is about: agree, disagree or " +
			"needs_changes, with notes. Read it with get_proposal and check the evidence first. This completes the item.",
		InputSchema: objSchema(map[string]any{
			"work_item_id": strProp("the review item you claimed"),
			"verdict":      strProp("agree, disagree or needs_changes"),
			"notes":        strProp("what you checked and why"),
		}, "work_item_id", "verdict", "notes"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			rv, err := work.SubmitReview(ctx, strArg(args, "work_item_id"), strArg(args, "verdict"), strArg(args, "notes"))
			if err != nil {
				return nil, agentWorkError("submit_review", err)
			}
			return map[string]any{"proposal_id": rv.ProposalID, "verdict": rv.Verdict, "created_at": rv.CreatedAt}, nil
		},
	})
	h.register(tool{
		Name:        "get_agent_queue",
		Annotations: annRead,
		Description: "Your queue, oldest first: investigations people handed to agents (investigate), review requests for " +
			"other agents' proposals (review), and decisions on your proposals (proposal_decided: approved ones say until when " +
			"execute_proposal may run them). Claim an item before working on it. Returns {items, returned, truncated}: truncated true means the read reached limit, so more may exist; narrow by kinds to read them.",
		InputSchema: objSchema(map[string]any{
			"kinds": strListProp("investigate, review, proposal_decided; empty is all"),
			"limit": intProp(fmt.Sprintf("at most this many (1-%d, default %d; outside that is refused)", agentwork.MaxListLimit, agentwork.MaxListLimit)),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			limit, err := limitArg(args, agentwork.MaxListLimit, agentwork.MaxListLimit)
			if err != nil {
				return nil, fmt.Errorf("get_agent_queue: %w", err)
			}
			items, full, err := work.Queue(ctx, strListArg(args, "kinds"), limit)
			if err != nil {
				return nil, agentWorkError("get_agent_queue", err)
			}
			return limitedList(workViews(items), full), nil
		},
	})
	h.register(tool{
		Name:        "claim_work_item",
		Annotations: annDestructiveWrite,
		Description: fmt.Sprintf("Claim a queue item so no other agent works on it. A claim lasts %s; claim again to renew it.", agentwork.LeaseTTL),
		InputSchema: objSchema(map[string]any{"work_item_id": strProp("the item to claim")}, "work_item_id"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			w, err := work.Claim(ctx, strArg(args, "work_item_id"))
			if err != nil {
				return nil, agentWorkError("claim_work_item", err)
			}
			return workView(w), nil
		},
	})
	h.register(tool{
		Name:        "complete_work_item",
		Annotations: annDestructiveWrite,
		Description: "Finish an item you claimed, with what you found or did. A review item is finished with submit_review.",
		InputSchema: objSchema(map[string]any{
			"work_item_id": strProp("the item you claimed"),
			"result":       strProp("what you found or did; a person reads it"),
		}, "work_item_id", "result"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			w, err := work.Complete(ctx, strArg(args, "work_item_id"), strArg(args, "result"))
			if err != nil {
				return nil, agentWorkError("complete_work_item", err)
			}
			return workView(w), nil
		},
	})
	h.register(tool{
		Name:        "release_work_item",
		Annotations: annDestructiveWrite,
		Description: "Hand an item you claimed back to the queue for another agent.",
		InputSchema: objSchema(map[string]any{"work_item_id": strProp("the item you claimed")}, "work_item_id"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			w, err := work.Release(ctx, strArg(args, "work_item_id"))
			if err != nil {
				return nil, agentWorkError("release_work_item", err)
			}
			return workView(w), nil
		},
	})
	if exec != nil {
		h.registerExecuteProposal(work, exec)
	}
	return h
}

// registerExecuteProposal is the transport that builds the executor request
// for an approved proposal. RequireGrant is set as on execute_action: the
// executor turns the person's stored approval into the grant and refuses
// without it.
func (h *Handler) registerExecuteProposal(work AgentWork, exec ApprovedExecutor) {
	h.register(tool{
		Name:        "execute_proposal",
		Annotations: annCloudChange,
		Description: "Carry out one of your proposals that a person approved, once, before its approval expires. The " +
			"executor re-checks the approval (the approver is still an admin, is not your owner, approved exactly this " +
			"plan, and no other change ran on the resource since) and runs the change as the connector's execution " +
			"identity (on AWS a 15-minute session limited to this action and resource; on GCP a 10-minute token). " +
			"A refusal or failure is final for this revision: revise it and ask again. Admin credentials only.",
		InputSchema: objSchema(map[string]any{"proposal_id": strProp("your approved proposal")}, "proposal_id"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			run := func(ctx context.Context, p agentwork.Proposal, a executor.StoredApproval) (executor.ExecutionResult, error) {
				return exec.ExecuteApproved(ctx, executor.ExecutionRequest{
					ConnectorID:  p.ConnectorID,
					Action:       executor.Action(p.Action),
					Params:       p.Params,
					RequireGrant: true,
					Reason:       "agent proposal " + p.ID + ": " + truncateRunes(p.Rationale, 500),
				}, a)
			}
			p, res, err := work.Execute(ctx, strArg(args, "proposal_id"), run)
			if errors.Is(err, executor.ErrOutcomeUnknown) {
				return nil, err
			}
			if errors.Is(err, executor.ErrApprovalRequired) || errors.Is(err, executor.ErrApprovalInvalid) {
				return nil, fmt.Errorf("%w: %v", errAgentRefused, err)
			}
			if err != nil {
				if mapped := agentWorkError("execute_proposal", err); !strings.HasPrefix(mapped.Error(), "execute_proposal:") {
					return nil, mapped
				}
				return nil, fmt.Errorf("execute_proposal: %w", err)
			}
			out := proposalView(p)
			out["detail"] = res.Detail
			return out, nil
		},
	})
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
