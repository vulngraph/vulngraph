package correctness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Handler is the REST side of correctness reports, for the UI; agents use the
// MCP tools. Both answer from the same service, so they give the same numbers.
type Handler struct{ svc *Service }

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

type runResponse struct {
	At     time.Time `json:"at"`
	Result string    `json:"result"`
}

// TruthCaseResponse is a truth case on the wire. The MCP tools return it too.
type TruthCaseResponse struct {
	ID          string `json:"id"`
	ReportID    string `json:"report_id"`
	SubjectKind string `json:"subject_kind"`
	SubjectID   string `json:"subject_id"`
	Probe       string `json:"probe"`
	Field       string `json:"field"`
	Predicate   string `json:"predicate"`
	// Expected is a JSON scalar, null for is_unknown.
	Expected any    `json:"expected"`
	State    string `json:"state"`
	// LastResult is pass, fail or unknown ("" before the first scheduled
	// run); unknown is never a pass.
	LastRunAt    *time.Time `json:"last_run_at"`
	LastResult   string     `json:"last_result"`
	LastObserved string     `json:"last_observed"`
	LastDetail   string     `json:"last_detail"`
	// Stale is a passing case whose last 3 runs were all unknown: it passed
	// once, at last_pass_at, and nothing has observed the answer since.
	Stale      bool          `json:"stale"`
	LastPassAt *time.Time    `json:"last_pass_at"`
	History    []runResponse `json:"history"`
	PinnedBy   string        `json:"pinned_by"`
	CreatedAt  time.Time     `json:"created_at"`
}

// ReportResponse is a report on the wire. The MCP tools return it too.
type ReportResponse struct {
	ID              string             `json:"id"`
	SubjectKind     string             `json:"subject_kind"`
	SubjectID       string             `json:"subject_id"`
	Claim           string             `json:"claim"`
	Expected        string             `json:"expected"`
	Evidence        string             `json:"evidence"`
	Links           []string           `json:"links"`
	ReporterKind    string             `json:"reporter_kind"`
	Reporter        string             `json:"reporter"`
	Status          string             `json:"status"`
	StatusNote      string             `json:"status_note"`
	StatusBy        string             `json:"status_by"`
	FixProposalID   string             `json:"fix_proposal_id"`
	Regressions     int                `json:"regressions"`
	LastRegressedAt *time.Time         `json:"last_regressed_at"`
	CreatedAt       time.Time          `json:"created_at"`
	UpdatedAt       time.Time          `json:"updated_at"`
	TruthCase       *TruthCaseResponse `json:"truth_case,omitempty"`
}

// OutcomeResponse is one case's result from a re-check run now.
type OutcomeResponse struct {
	CaseID    string `json:"case_id"`
	ReportID  string `json:"report_id"`
	Probe     string `json:"probe"`
	Field     string `json:"field"`
	Predicate string `json:"predicate"`
	Result    string `json:"result"`
	Observed  string `json:"observed"`
	Detail    string `json:"detail"`
}

type reportListResponse struct {
	Reports   []ReportResponse `json:"reports"`
	Truncated bool             `json:"truncated"`
}

type caseListResponse struct {
	TruthCases []TruthCaseResponse `json:"truth_cases"`
	Truncated  bool                `json:"truncated"`
}

// RecheckResponse counts and lists a re-check run now.
type RecheckResponse struct {
	Pass       int               `json:"pass"`
	Fail       int               `json:"fail"`
	Unknown    int               `json:"unknown"`
	Outcomes   []OutcomeResponse `json:"outcomes"`
	TotalCases int               `json:"total_cases"`
	Truncated  bool              `json:"truncated"`
}

func optTimePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// ToReportResponse maps a report, and its truth case when given, to the wire.
func ToReportResponse(r Report, c *TruthCase) ReportResponse {
	links := r.Links
	if links == nil {
		links = []string{}
	}
	out := ReportResponse{
		ID: r.ID, SubjectKind: r.SubjectKind, SubjectID: r.SubjectID, Claim: r.Claim, Expected: r.Expected,
		Evidence: r.Evidence, Links: links, ReporterKind: r.ReporterKind, Reporter: r.Reporter, Status: r.Status,
		StatusNote: r.StatusNote, StatusBy: r.StatusBy, FixProposalID: r.FixProposalID, Regressions: r.Regressions,
		LastRegressedAt: optTimePtr(r.LastRegressedAt), CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
	if c != nil {
		tc := ToTruthCaseResponse(*c)
		out.TruthCase = &tc
	}
	return out
}

// ToTruthCaseResponse maps a truth case to the wire.
func ToTruthCaseResponse(c TruthCase) TruthCaseResponse {
	history := make([]runResponse, len(c.History))
	for i, h := range c.History {
		history[i] = runResponse(h)
	}
	return TruthCaseResponse{
		ID: c.ID, ReportID: c.ReportID, SubjectKind: c.SubjectKind, SubjectID: c.SubjectID, Probe: c.Probe,
		Field: c.Field, Predicate: c.Predicate, Expected: c.Expected, State: c.State, LastRunAt: optTimePtr(c.LastRunAt),
		LastResult: c.LastResult, LastObserved: c.LastObserved, LastDetail: c.LastDetail, History: history,
		Stale: c.Stale(), LastPassAt: optTimePtr(c.LastPassAt),
		PinnedBy: c.PinnedBy, CreatedAt: c.CreatedAt,
	}
}

// ToRecheckResponse counts a re-check run now and maps its outcomes.
func ToRecheckResponse(result RecheckResult) RecheckResponse {
	os := result.Outcomes
	out := RecheckResponse{Outcomes: make([]OutcomeResponse, len(os)), TotalCases: result.TotalCases, Truncated: result.Truncated}
	for i, o := range os {
		out.Outcomes[i] = OutcomeResponse{
			CaseID: o.CaseID, ReportID: o.ReportID, Probe: o.Probe, Field: o.Field, Predicate: o.Predicate,
			Result: o.Result, Observed: o.Observed, Detail: o.Detail,
		}
		switch o.Result {
		case ResultPass:
			out.Pass++
		case ResultFail:
			out.Fail++
		default:
			out.Unknown++
		}
	}
	return out
}

func splitList(v string) []string {
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

// limitParam reads ?limit=: absent is 0 (the service's default page), and
// anything but an integer in 1..MaxListLimit is refused, as the API contract
// declares it. A limit clamped or defaulted silently would hand back a page
// of a size the caller did not ask for.
func limitParam(r *http.Request) (int, error) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > MaxListLimit {
		return 0, errs.InvalidInput(fmt.Sprintf("limit must be an integer from 1 to %d", MaxListLimit))
	}
	return n, nil
}

// List returns reports, newest first, by ?status= (comma-separated) and
// ?subject_id=.
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, err := limitParam(r)
	if err != nil {
		errs.WriteHTTPError(w, err)
		return
	}
	rs, more, err := h.svc.List(r.Context(), ReportFilter{Statuses: splitList(q.Get("status")), SubjectID: q.Get("subject_id"), Limit: limit})
	if h.writeError(w, r, err, "list correctness reports") {
		return
	}
	out := reportListResponse{Reports: make([]ReportResponse, len(rs)), Truncated: more}
	for i, rep := range rs {
		out.Reports[i] = ToReportResponse(rep, nil)
	}
	writeJSON(r.Context(), w, http.StatusOK, out)
}

// Get returns one report with its truth case.
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	rep, c, err := h.svc.Get(r.Context(), r.PathValue("id"))
	if h.writeError(w, r, err, "get correctness report") {
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, ToReportResponse(rep, c))
}

type reportRequest struct {
	SubjectKind string   `json:"subject_kind"`
	SubjectID   string   `json:"subject_id"`
	Claim       string   `json:"claim"`
	Expected    string   `json:"expected"`
	Evidence    string   `json:"evidence"`
	Links       []string `json:"links"`
}

// Create files a report. Any signed-in role, rate-limited per user.
func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	var req reportRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with subject_kind, subject_id, claim, expected, and optional evidence and links"))
		return
	}
	rep, err := h.svc.Report(r.Context(), NewReport(req))
	if h.writeError(w, r, err, "file correctness report") {
		return
	}
	writeJSON(r.Context(), w, http.StatusCreated, ToReportResponse(rep, nil))
}

type moveRequest struct {
	Status        string `json:"status"`
	Note          string `json:"note"`
	FixProposalID string `json:"fix_proposal_id"`
}

// Move moves a report through its lifecycle. Admins (the router gates it, and
// the service checks the role itself).
func (h *Handler) Move(w http.ResponseWriter, r *http.Request) {
	var req moveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with status, and an optional note and fix_proposal_id"))
		return
	}
	rep, err := h.svc.Move(r.Context(), r.PathValue("id"), req.Status, req.Note, req.FixProposalID)
	if h.writeError(w, r, err, "move correctness report") {
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, ToReportResponse(rep, nil))
}

type pinRequest struct {
	Probe     string `json:"probe"`
	Field     string `json:"field"`
	Predicate string `json:"predicate"`
	Expected  any    `json:"expected"`
	SubjectID string `json:"subject_id"`
}

// Pin turns a confirmed report into a truth case. Admins (the router gates
// it, and the service checks the role itself).
func (h *Handler) Pin(w http.ResponseWriter, r *http.Request) {
	var req pinRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with probe, field, predicate, expected, and an optional subject_id"))
		return
	}
	c, err := h.svc.Pin(r.Context(), NewTruthCase{
		ReportID: r.PathValue("id"), Probe: req.Probe, Field: req.Field, Predicate: req.Predicate,
		Expected: req.Expected, SubjectID: req.SubjectID,
	})
	if h.writeError(w, r, err, "pin truth case") {
		return
	}
	writeJSON(r.Context(), w, http.StatusCreated, ToTruthCaseResponse(c))
}

// Unpin deletes a truth case. Admins (the router gates it, and the service
// checks the role itself).
func (h *Handler) Unpin(w http.ResponseWriter, r *http.Request) {
	if h.writeError(w, r, h.svc.Unpin(r.Context(), r.PathValue("id")), "unpin truth case") {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Cases returns truth cases, oldest first, by ?state= (comma-separated).
func (h *Handler) Cases(w http.ResponseWriter, r *http.Request) {
	limit, err := limitParam(r)
	if err != nil {
		errs.WriteHTTPError(w, err)
		return
	}
	cs, more, err := h.svc.Cases(r.Context(), CaseFilter{States: splitList(r.URL.Query().Get("state")), Limit: limit})
	if h.writeError(w, r, err, "list truth cases") {
		return
	}
	out := caseListResponse{TruthCases: make([]TruthCaseResponse, len(cs)), Truncated: more}
	for i, c := range cs {
		out.TruthCases[i] = ToTruthCaseResponse(c)
	}
	writeJSON(r.Context(), w, http.StatusOK, out)
}

type recheckRequest struct {
	CaseIDs []string `json:"case_ids"`
	Limit   int      `json:"limit"`
}

// Recheck runs truth cases' probes now and returns each result. Read-only:
// nothing is recorded. Any signed-in role, rate-limited per user.
func (h *Handler) Recheck(w http.ResponseWriter, r *http.Request) {
	var req recheckRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with optional case_ids and limit"))
		return
	}
	os, err := h.svc.RecheckNow(r.Context(), req.CaseIDs, req.Limit)
	if h.writeError(w, r, err, "recheck truth cases") {
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, ToRecheckResponse(os))
}

// writeError maps a service error to its RFC 9457 response and reports
// whether it wrote one. The reason a caller can act on is kept.
func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error, op string) bool {
	if err == nil {
		return false
	}
	msg := Reason(err)
	var out error
	switch {
	case errors.Is(err, ErrNotFound):
		out = errs.NotFound("not found")
	case errors.Is(err, ErrForbidden):
		out = errs.Forbidden(msg)
	case errors.Is(err, ErrWrongState), errors.Is(err, ErrTooMany):
		out = errs.Conflict(msg)
	case errors.Is(err, ErrInvalid):
		out = errs.InvalidInput(msg)
	case errors.Is(err, ErrRateLimited):
		retry := 60
		var rl *RateLimitError
		if errors.As(err, &rl) {
			retry = rl.RetryAfter()
		}
		errs.WriteHTTPRateLimitError(r.Context(), w, retry)
		return true
	default:
		log.FromContext(r.Context()).Error().Err(err).Msg(op + " failed")
		out = errs.Internal(op + " failed")
	}
	errs.WriteHTTPError(w, out)
	return true
}

// Reason is the part of a service error a caller can act on: the text after
// the last "correctness: ".
func Reason(err error) string {
	msg := err.Error()
	if i := strings.LastIndex(msg, "correctness: "); i >= 0 {
		msg = msg[i+len("correctness: "):]
	}
	return msg
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}
