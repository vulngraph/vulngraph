package agentwork

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Handler is the people's side of agent work: reading proposals and the
// queue, deciding proposals, and handing investigations to agents. Agents use
// the MCP tools.
type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

type reviewResponse struct {
	Verdict      string    `json:"verdict"`
	Notes        string    `json:"notes"`
	Reviewer     string    `json:"reviewer"`
	ReviewerKind string    `json:"reviewer_kind"`
	CreatedAt    time.Time `json:"created_at"`
}

type proposalResponse struct {
	// Kind is cloud_action, or code_fix: a plan to open a pull request that
	// runs nothing in Vulngraph. A code fix's params are repo, path,
	// reviewers, summary and patch_summary.
	Kind              string            `json:"kind"`
	ID                string            `json:"id"`
	RootID            string            `json:"root_id"`
	Revision          int               `json:"revision"`
	SupersedesID      string            `json:"supersedes_id"`
	Status            string            `json:"status"`
	FindingID         string            `json:"finding_id"`
	WorkItemID        string            `json:"work_item_id"`
	ConnectorID       string            `json:"connector_id"`
	Action            string            `json:"action"`
	Params            map[string]string `json:"params"`
	Plan              string            `json:"plan"`
	Destructive       bool              `json:"destructive"`
	Rationale         string            `json:"rationale"`
	Agent             string            `json:"agent"`
	ProposedBy        string            `json:"proposed_by"`
	CreatedAt         time.Time         `json:"created_at"`
	DecidedBy         string            `json:"decided_by"`
	DecidedAt         *time.Time        `json:"decided_at"`
	DecisionReason    string            `json:"decision_reason"`
	ApprovalExpiresAt *time.Time        `json:"approval_expires_at"`
	ExecutedAt        *time.Time        `json:"executed_at"`
	ExecutionDetail   string            `json:"execution_detail"`
	ExecutionError    string            `json:"execution_error"`
	Reviews           []reviewResponse  `json:"reviews"`
	// The display fields are resolved at read time. A name that could not be
	// resolved is left out, never sent empty, and display_known is false.
	AgentName       string `json:"agent_name,omitempty"`
	ConnectorName   string `json:"connector_name,omitempty"`
	AccountID       string `json:"account_id,omitempty"`
	AccountLabel    string `json:"account_label,omitempty"`
	FindingTitle    string `json:"finding_title,omitempty"`
	FindingSeverity string `json:"finding_severity,omitempty"`
	ResourceName    string `json:"resource_name,omitempty"`
	DisplayKnown    bool   `json:"display_known"`
}

type workItemResponse struct {
	ID           string     `json:"id"`
	Kind         string     `json:"kind"`
	Status       string     `json:"status"`
	SubjectKind  string     `json:"subject_kind"`
	SubjectID    string     `json:"subject_id"`
	Title        string     `json:"title"`
	Instructions string     `json:"instructions"`
	Assignee     string     `json:"assignee"`
	CreatedBy    string     `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	ClaimedBy    string     `json:"claimed_by"`
	LeaseUntil   *time.Time `json:"lease_until"`
	CompletedAt  *time.Time `json:"completed_at"`
	Result       string     `json:"result"`
}

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func toProposalResponse(p Proposal, d Display, now time.Time) proposalResponse {
	reviews := make([]reviewResponse, len(p.Reviews))
	for i, r := range p.Reviews {
		reviews[i] = reviewResponse{Verdict: r.Verdict, Notes: r.Notes, Reviewer: r.Reviewer, ReviewerKind: r.ReviewerKind, CreatedAt: r.CreatedAt}
	}
	params := p.Params
	if params == nil {
		params = map[string]string{}
	}
	return proposalResponse{
		Kind: p.Kind, ID: p.ID, RootID: p.RootID, Revision: p.Revision, SupersedesID: p.SupersedesID, Status: p.EffectiveStatus(now),
		FindingID: p.FindingID, WorkItemID: p.WorkItemID, ConnectorID: p.ConnectorID, Action: p.Action, Params: params,
		Plan: p.Plan, Destructive: p.Destructive, Rationale: p.Rationale, Agent: p.Agent, ProposedBy: p.ProposedBy,
		CreatedAt: p.CreatedAt, DecidedBy: p.DecidedBy, DecidedAt: optTime(p.DecidedAt), DecisionReason: p.DecisionReason,
		ApprovalExpiresAt: optTime(p.ApprovalExpiresAt), ExecutedAt: optTime(p.ExecutedAt),
		ExecutionDetail: p.ExecutionDetail, ExecutionError: p.ExecutionError, Reviews: reviews,
		AgentName: d.AgentName, ConnectorName: d.ConnectorName, AccountID: d.AccountID, AccountLabel: d.AccountLabel, FindingTitle: d.FindingTitle,
		FindingSeverity: d.FindingSeverity, ResourceName: d.ResourceName, DisplayKnown: d.Known,
	}
}

func toWorkItemResponse(w WorkItem, now time.Time) workItemResponse {
	return workItemResponse{
		ID: w.ID, Kind: w.Kind, Status: w.EffectiveStatus(now), SubjectKind: w.SubjectKind, SubjectID: w.SubjectID,
		Title: w.Title, Instructions: w.Instructions, Assignee: w.Assignee, CreatedBy: w.CreatedBy, CreatedAt: w.CreatedAt,
		ExpiresAt: w.ExpiresAt, ClaimedBy: w.ClaimedBy, LeaseUntil: optTime(w.LeaseUntil), CompletedAt: optTime(w.CompletedAt),
		Result: w.Result,
	}
}

func splitList(v string) []string {
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

// limitParam reads ?limit=; anything unparsable, or out of int32 range, is 0
// (the default page), and the service clamps the rest.
func limitParam(r *http.Request) int {
	n, err := strconv.ParseInt(r.URL.Query().Get("limit"), 10, 32)
	if err != nil {
		return 0
	}
	return int(n)
}

// listResponse is a page of a capped list. truncated true means more exist
// past it; next_cursor (passed back as ?cursor=) reads them, and is absent
// when nothing more exists.
type listResponse[T any] struct {
	Items      []T    `json:"items"`
	Truncated  bool   `json:"truncated"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// ListProposals returns proposals, newest first, by ?status= (comma-separated)
// and ?finding_id=, each with its reviews, paged by ?limit= and ?cursor=. Any
// signed-in user.
func (h *Handler) ListProposals(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	after, err := DecodeCursor(q.Get("cursor"))
	if h.writeError(w, r, err, "list agent proposals") {
		return
	}
	page, err := h.svc.List(r.Context(), ProposalFilter{
		Statuses: splitList(q.Get("status")), FindingID: q.Get("finding_id"), After: after, Limit: limitParam(r),
	}, false)
	if h.writeError(w, r, err, "list agent proposals") {
		return
	}
	now := time.Now()
	display := h.svc.Display(r.Context(), page.Items)
	out := listResponse[proposalResponse]{Items: make([]proposalResponse, len(page.Items)), Truncated: page.Truncated, NextCursor: page.NextCursor}
	for i, p := range page.Items {
		out.Items[i] = toProposalResponse(p, display[i], now)
	}
	writeJSON(r.Context(), w, http.StatusOK, out)
}

// GetProposal returns one proposal with its reviews.
func (h *Handler) GetProposal(w http.ResponseWriter, r *http.Request) {
	p, err := h.svc.Get(r.Context(), r.PathValue("id"))
	if h.writeError(w, r, err, "get agent proposal") {
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, h.proposalResponse(r.Context(), p))
}

func (h *Handler) proposalResponse(ctx context.Context, p Proposal) proposalResponse {
	return toProposalResponse(p, h.svc.Display(ctx, []Proposal{p})[0], time.Now())
}

type decisionRequest struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

// Decide approves, denies or asks for changes on a pending proposal. Admins on
// a signed-in session (the router gates both).
func (h *Handler) Decide(w http.ResponseWriter, r *http.Request) {
	var req decisionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with decision (approved, denied or changes_requested) and reason"))
		return
	}
	p, err := h.svc.Decide(r.Context(), r.PathValue("id"), req.Decision, req.Reason)
	if h.writeError(w, r, err, "decide agent proposal") {
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, h.proposalResponse(r.Context(), p))
}

type reviewRequest struct {
	Question string `json:"question"`
	Assignee string `json:"assignee"`
}

// RequestReview queues a second opinion on a proposal from other agents.
func (h *Handler) RequestReview(w http.ResponseWriter, r *http.Request) {
	var req reviewRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with question and an optional assignee"))
		return
	}
	item, err := h.svc.RequestReview(r.Context(), r.PathValue("id"), req.Question, req.Assignee)
	if h.writeError(w, r, err, "request agent review") {
		return
	}
	writeJSON(r.Context(), w, http.StatusCreated, toWorkItemResponse(item, time.Now()))
}

// ListWork returns the queue, newest first, by ?status=, paged by ?limit=
// and ?cursor=.
func (h *Handler) ListWork(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	after, err := DecodeCursor(q.Get("cursor"))
	if h.writeError(w, r, err, "list agent work") {
		return
	}
	page, err := h.svc.ListWork(r.Context(), splitList(q.Get("status")), after, limitParam(r))
	if h.writeError(w, r, err, "list agent work") {
		return
	}
	now := time.Now()
	out := listResponse[workItemResponse]{Items: make([]workItemResponse, len(page.Items)), Truncated: page.Truncated, NextCursor: page.NextCursor}
	for i, it := range page.Items {
		out.Items[i] = toWorkItemResponse(it, now)
	}
	writeJSON(r.Context(), w, http.StatusOK, out)
}

type workRequest struct {
	SubjectKind  string `json:"subject_kind"`
	SubjectID    string `json:"subject_id"`
	Title        string `json:"title"`
	Instructions string `json:"instructions"`
	Assignee     string `json:"assignee"`
}

// CreateWork hands an investigation of a finding or an asset to agents.
func (h *Handler) CreateWork(w http.ResponseWriter, r *http.Request) {
	var req workRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with subject_kind, subject_id, title, instructions and an optional assignee"))
		return
	}
	item, err := h.svc.CreateWork(r.Context(), NewWorkItem{
		Kind: KindInvestigate, SubjectKind: req.SubjectKind, SubjectID: req.SubjectID, Title: req.Title,
		Instructions: req.Instructions, Assignee: req.Assignee,
	})
	if h.writeError(w, r, err, "create agent work") {
		return
	}
	writeJSON(r.Context(), w, http.StatusCreated, toWorkItemResponse(item, time.Now()))
}

// CancelWork withdraws an unfinished item.
func (h *Handler) CancelWork(w http.ResponseWriter, r *http.Request) {
	item, err := h.svc.CancelWork(r.Context(), r.PathValue("id"))
	if h.writeError(w, r, err, "cancel agent work") {
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, toWorkItemResponse(item, time.Now()))
}

// writeError maps a service error to its RFC 9457 response and reports
// whether it wrote one. The reason a caller can act on is kept.
func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error, op string) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	if i := strings.LastIndex(msg, "agentwork: "); i >= 0 {
		msg = msg[i+len("agentwork: "):]
	}
	var out error
	switch {
	case errors.Is(err, ErrNotFound):
		out = errs.NotFound("not found")
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrNeedsPerson), errors.Is(err, ErrNeedsAgent),
		errors.Is(err, ErrNotYours), errors.Is(err, ErrOwnProposal):
		out = errs.Forbidden(msg)
	case errors.Is(err, ErrWrongState), errors.Is(err, ErrTooMany):
		out = errs.Conflict(msg)
	case errors.Is(err, ErrInvalid), errors.Is(err, ErrNotRunnable):
		out = errs.InvalidInput(msg)
	default:
		log.FromContext(r.Context()).Error().Err(err).Msg(op + " failed")
		out = errs.Internal(op + " failed")
	}
	errs.WriteHTTPError(w, out)
	return true
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}
