package mcp

// Read-only views of the decision trail and the review queue. Nothing here
// resolves, approves or denies: a verdict is a person's, recorded through the
// session-only POST /api/queue/resolve. The trail and queue span the whole
// estate, so a credential limited to some accounts is refused.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/executor"
	"github.com/vulngraph/vulngraph/internal/app/govern"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type DecisionExecutionReader interface {
	PlanDecisionPage(ctx context.Context, decisionID, cursor string) (executor.DecisionPlan, error)
}

// WithDecisionExecution registers the admin-only execution audit read.
func (h *Handler) WithDecisionExecution(reader DecisionExecutionReader) *Handler {
	h.register(tool{
		Name:        "get_decision_execution_audit",
		Annotations: annRead,
		pages:       "audit",
		Description: "Read one page of a decision's execution audit, as GET /api/decisions/{id}/execution. Admin only; unavailable to account-limited credentials. audit_known false means the trail could not be read; audit_truncated means more rows exist and next_cursor reads the next page.",
		InputSchema: objSchema(map[string]any{
			"decision_id": strProp("the decision id"),
			"cursor":      strProp("next_cursor from the previous page"),
		}, "decision_id"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			u, ok := auth.UserFromContext(ctx)
			if !ok || u.Role != auth.RoleAdmin {
				return nil, errForbidden
			}
			if _, scoped := estatescope.From(ctx); scoped {
				return nil, errForbidden
			}
			id, _ := args["decision_id"].(string)
			if strings.TrimSpace(id) == "" {
				return nil, fmt.Errorf("%w: decision_id is required", errInvalidParams)
			}
			cursor, _ := args["cursor"].(string)
			p, err := reader.PlanDecisionPage(ctx, id, cursor)
			if errors.Is(err, executor.ErrBadParams) {
				return nil, fmt.Errorf("%w: invalid audit cursor", errInvalidParams)
			}
			if err != nil {
				return nil, fmt.Errorf("get_decision_execution_audit: %w", err)
			}
			rows := make([]map[string]any, len(p.Audit))
			for i, e := range p.Audit {
				rows[i] = map[string]any{"ts": e.TS.UTC().Format(time.RFC3339), "actor": e.Actor, "action": e.Action, "details": e.Details}
			}
			out := map[string]any{"audit": rows, "audit_known": p.AuditKnown, "audit_truncated": p.AuditTruncated}
			if p.AuditNextCursor != "" {
				out["next_cursor"] = p.AuditNextCursor
			}
			return out, nil
		},
	})
	return h
}

// DecisionReader reads the decision trail. *respond.Handler implements it.
type DecisionReader interface {
	DecisionsPage(ctx context.Context, cursor string, limit int, filter respond.DecisionFilter) (respond.DecisionsPage, error)
	DecisionsSummaryReport(ctx context.Context) (respond.DecisionsSummaryResponse, error)
}

// ReviewQueueReader reads the decisions awaiting a person. *govern.Service implements it.
type ReviewQueueReader interface {
	QueueFrom(ctx context.Context, actionClass, scanCursor string) (govern.Queue, error)
}

// reviewQueueResult is a GET /api/queue page with the verdict count of GET
// /api/queue/summary, over the whole queue the page is cut from. Like total,
// it is a floor when the scan was cut (VerdictsLowerBound).
type reviewQueueResult struct {
	Verdicts           int  `json:"verdicts"`
	VerdictsLowerBound bool `json:"verdicts_lower_bound"`
	govern.QueueResponse
}

// coldStartNote explains confidence_reason in the decision tool descriptions,
// so an agent does not read a cold start as a warning about the plan.
const coldStartNote = "confidence_reason cold_start means cold start (no outcome history yet) for the action class and resource type: " +
	"the insufficient band is the starting state, not a judgment of the plan. Evidence accrues from governor denials, recorded as failures, and from fixes the executor ran, recorded as successes. " +
	"Denials alone can move the band only to low, so for a resource type with no executor action (an IAM role, say) confidence cannot rise above low: denying its proposals does not make the escalations stop. " +
	"thin_history means some outcomes but too few, measured means the band rests on enough evidence, unknown means the record or lookup does not say."

// defaultDecisionsLimit is list_decisions' page size when none is asked for:
// small enough that a page of decisions, each with its fix guidance, fits
// under maxResultBytes.
const defaultDecisionsLimit = 25

// defaultQueueLimit is get_review_queue's page size when none is asked for.
const defaultQueueLimit = 50

// WithDecisions registers the read-only decision trail and review queue tools.
func (h *Handler) WithDecisions(d DecisionReader, q ReviewQueueReader) *Handler {
	h.register(tool{
		Name:        "get_decisions_summary",
		Annotations: annRead,
		Description: "Whole-trail aggregates of the agent decision trail, as GET /api/decisions/summary: totals by outcome (observed, escalated, parked for approval, " +
			"suppressed by verdict), quick wins, unique resources, counts by action class, confidence band and escalation reason, and the findings escalated over and over (hotspots). " +
			"confidence_reasons counts what each band rested on and cold_start_escalations the insufficient_confidence escalations made in cold start: " +
			coldStartNote,
		InputSchema: objSchema(nil),
		handler: func(ctx context.Context, _ map[string]any) (any, error) {
			sum, err := d.DecisionsSummaryReport(ctx)
			if err != nil {
				return nil, fmt.Errorf("get_decisions_summary: %w", err)
			}
			return sum, nil
		},
	})
	h.register(tool{
		Name:        "list_decisions",
		Annotations: annRead,
		pages:       "items",
		Description: "One page of the agent decision trail, newest first, as GET /api/decisions: each decision's action, actor, target finding (title and resource), " +
			"the fix guidance if one fits and its confidence_reason. details (the decision's audit record as an object: rationale, concerns, plan notes) and target_remediation " +
			"are left out unless include_details is true; get_finding_context carries the full reasoning of one finding. " +
			"target_id (a finding id), outcome and action_class narrow the read itself, so a filtered page is never a filter over a page already cut. " + coldStartNote +
			" next_cursor is present when more remain; pass it as cursor for the next page. Read only.",
		InputSchema: objSchema(map[string]any{
			"limit":           intProp(fmt.Sprintf("page size (1-%d, default %d)", respond.DecisionsPageLimit, defaultDecisionsLimit)),
			"cursor":          strProp("next_cursor from the previous page"),
			"include_details": boolProp("also return each decision's details and target_remediation (default false; use a small limit)"),
			"target_id":       strProp("optional: only decisions on this finding id"),
			"outcome":         strProp("optional: observed, escalated, parked_for_approval, suppressed_by_verdict, needs_action (escalated or parked) or safe_to_fix"),
			"action_class":    strProp("optional: observe, remediate, modify, isolate or destroy"),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			limit, err := optionalInt(args, "limit")
			if err != nil {
				return nil, fmt.Errorf("list_decisions: %w", err)
			}
			if args["limit"] == nil {
				limit = defaultDecisionsLimit
			}
			if limit < 1 || limit > respond.DecisionsPageLimit {
				return nil, fmt.Errorf("list_decisions: %w: limit must be between 1 and %d", errInvalidParams, respond.DecisionsPageLimit)
			}
			cursor, err := optionalString(args, "cursor")
			if err != nil {
				return nil, fmt.Errorf("list_decisions: %w", err)
			}
			details, err := optionalBool(args, "include_details")
			if err != nil {
				return nil, fmt.Errorf("list_decisions: %w", err)
			}
			var filter respond.DecisionFilter
			for key, dst := range map[string]*string{"target_id": &filter.TargetID, "outcome": &filter.Outcome, "action_class": &filter.ActionClass} {
				if *dst, err = optionalString(args, key); err != nil {
					return nil, fmt.Errorf("list_decisions: %w", err)
				}
			}
			page, err := d.DecisionsPage(ctx, cursor, limit, filter)
			switch {
			case errors.Is(err, respond.ErrInvalidCursor):
				return nil, fmt.Errorf("list_decisions: %w: cursor is not one this server issued", errInvalidParams)
			case errors.Is(err, respond.ErrInvalidFilter):
				return nil, fmt.Errorf("list_decisions: %w: %w", errInvalidParams, err)
			case err != nil:
				return nil, fmt.Errorf("list_decisions: %w", err)
			}
			return decisionsPage(page, details), nil
		},
	})
	h.register(tool{
		Name:        "get_review_queue",
		Annotations: annRead,
		pages:       "items",
		Description: "The decisions awaiting a person's verdict, as GET /api/queue: clusters of findings with the proposed action class, outcome, worst score, " +
			"blast radius (blast_radius_known false means not measured, never small; blast_radius_lower_bound true means it is a floor, at least that many) and confidence with its confidence_reason. " + coldStartNote +
			" One page at a time: limit clusters (1-" + fmt.Sprint(govern.MaxQueuePage) + ", default " + fmt.Sprint(defaultQueueLimit) + ") after cursor (next_cursor of the previous page, present while more remain; a cluster that moved meanwhile is read again rather than skipped; cursor_stale true means the cursor could not be placed and the page started over); total counts the clusters over all pages. " +
			"The queue is built from a capped scan of the pending decisions, ranked isolate, destroy, remediate, modify, then observe, and within a class must-fix first, then by score band and score, then oldest first, so the cap cuts the least urgent observe decisions first. " +
			"Decisions a verdict already covers or whose finding closed are dropped before the cap, not after it. " +
			"truncated true (decisions_read below decisions_total) means clusters of the lowest-ranked classes or least urgent decisions may be missing or short; action_class narrows the scan ahead of its cap, and next_scan_cursor (present when the scan stopped at its cap) passed as scan_cursor builds the queue from the decisions past it, so every pending decision is readable. " +
			"verdicts counts the decisions a person makes over all pages (of action_class alone when given), grouped as the Decisions page groups them: Home's verdict card count. " +
			"Both total and verdicts cover only the decisions the scan read: when truncated is true they are floors (total_lower_bound and verdicts_lower_bound true, at least that many), never the whole queue. " +
			"A decision on a finding that has since been resolved, or is no longer stored, is left out: it counts toward no cluster, worst score or verdict. " +
			"A threat detection is the exception: it stays until a person gives a verdict, even once its detector resolved (archived) it. " +
			"READ ONLY: this tool cannot approve, deny or resolve anything; only a signed-in person does that.",
		InputSchema: objSchema(map[string]any{
			"action_class": strProp("optional: only clusters of this action class (observe, remediate, modify, isolate or destroy)"),
			"limit":        intProp(fmt.Sprintf("clusters per page (1-%d, default %d)", govern.MaxQueuePage, defaultQueueLimit)),
			"cursor":       strProp("next_cursor of the previous page"),
			"scan_cursor":  strProp("next_scan_cursor of a previous response, with the same action_class: the queue of the decisions past that scan's cap"),
		}),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			class, err := optionalString(args, "action_class")
			if err != nil {
				return nil, fmt.Errorf("get_review_queue: %w", err)
			}
			if class != "" && !respond.ValidActionClassFilters[class] {
				return nil, fmt.Errorf("get_review_queue: %w: invalid action_class: %s", errInvalidParams, class)
			}
			limit, err := optionalInt(args, "limit")
			if err != nil {
				return nil, fmt.Errorf("get_review_queue: %w", err)
			}
			if args["limit"] == nil {
				limit = defaultQueueLimit
			}
			if limit < 1 || limit > govern.MaxQueuePage {
				return nil, fmt.Errorf("get_review_queue: %w: limit must be 1-%d", errInvalidParams, govern.MaxQueuePage)
			}
			cursor, err := optionalString(args, "cursor")
			if err != nil {
				return nil, fmt.Errorf("get_review_queue: %w", err)
			}
			scanCursor, err := optionalString(args, "scan_cursor")
			if err != nil {
				return nil, fmt.Errorf("get_review_queue: %w", err)
			}
			queue, err := q.QueueFrom(ctx, class, scanCursor)
			if errors.Is(err, govern.ErrInvalidQueuePage) {
				return nil, fmt.Errorf("get_review_queue: %w: scan_cursor is not one this queue issued for this action_class", errInvalidParams)
			}
			if err != nil {
				return nil, fmt.Errorf("get_review_queue: %w", err)
			}
			page, err := govern.NewQueueResponse(queue, cursor, limit)
			if errors.Is(err, govern.ErrInvalidQueuePage) {
				return nil, fmt.Errorf("get_review_queue: %w: cursor is not one this queue issued", errInvalidParams)
			}
			if err != nil {
				return nil, fmt.Errorf("get_review_queue: %w", err)
			}
			return reviewQueueResult{Verdicts: govern.SummarizeQueue(queue.Items).Verdicts, VerdictsLowerBound: queue.Truncated(), QueueResponse: page}, nil
		},
	})
	return h
}

// decisionRow is a decision as list_decisions returns it: details is the
// audit record as an object, not a JSON string inside JSON.
type decisionRow struct {
	respond.DecisionResponse
	Details json.RawMessage `json:"details,omitempty"`
}

// decisionsListPage is respond.DecisionsPage with decisionRow items.
type decisionsListPage struct {
	Items      []decisionRow `json:"items"`
	NextCursor string        `json:"next_cursor,omitempty"`
}

// decisionsPage shapes a trail page for MCP. A details record that is not a
// JSON object or array is kept as a JSON string, so nothing is dropped.
func decisionsPage(page respond.DecisionsPage, withDetails bool) decisionsListPage {
	out := decisionsListPage{Items: make([]decisionRow, len(page.Items)), NextCursor: page.NextCursor}
	for i, d := range page.Items {
		row := decisionRow{DecisionResponse: d}
		switch {
		case !withDetails:
			row.TargetRemediation = ""
		case json.Valid([]byte(d.Details)) && len(d.Details) > 0 && (d.Details[0] == '{' || d.Details[0] == '['):
			row.Details = json.RawMessage(d.Details)
		case d.Details != "":
			row.Details, _ = json.Marshal(d.Details)
		}
		row.DecisionResponse.Details = ""
		out.Items[i] = row
	}
	return out
}
