package note

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

// Response is a note or claim on the wire.
type Response struct {
	ID          string     `json:"id"`
	SubjectKind string     `json:"subject_kind"`
	SubjectID   string     `json:"subject_id"`
	Body        string     `json:"body"`
	Author      string     `json:"author"`
	AuthorKind  string     `json:"author_kind"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	ConfirmedBy string     `json:"confirmed_by"`
	ConfirmedAt *time.Time `json:"confirmed_at"`
	// Claim fields. Value is {} on a plain note; Use and Check are set only on a claim.
	Relation string          `json:"relation"`
	Value    json.RawMessage `json:"value"`
	Audience []string        `json:"audience"`
	VerifyBy *time.Time      `json:"verify_by"`
	Use      string          `json:"use,omitempty"`
	Check    *CheckResponse  `json:"check,omitempty"`
	// ContentHash is what a person reviewed and sends back as if_hash to accept a claim.
	ContentHash string `json:"content_hash,omitempty"`
	// An agent's proposal: what it cited, who proposed it, how many credentials
	// proposed it again, and the declared claims it contradicts.
	Evidence            []Evidence          `json:"evidence,omitempty"`
	ProposedBy          *ProposedByResponse `json:"proposed_by,omitempty"`
	CitedByCount        int                 `json:"cited_by_count,omitempty"`
	Conflicts           []Response          `json:"conflicts,omitempty"`
	VerifiedByOutcomeAt *time.Time          `json:"verified_by_outcome_at,omitempty"`
	// A claim read from a repo's context file: where it came from and the blob SHA it was read at.
	Origin string `json:"origin,omitempty"`
	Anchor string `json:"anchor,omitempty"`
}

// ProposedByResponse names the credential that proposed a claim.
type ProposedByResponse struct {
	CredentialID   string `json:"credential_id"`
	CredentialName string `json:"credential_name"`
	// Owner is the person the credential belongs to.
	Owner string `json:"owner"`
}

// CheckResponse is a claim's latest recheck against the graph.
type CheckResponse struct {
	State     string     `json:"state"`
	Reason    string     `json:"reason,omitempty"`
	CheckedAt time.Time  `json:"checked_at"`
	ChangedAt *time.Time `json:"changed_at"`
}

// addRequest requires an explicit expiry: the API never invents one. A claim
// sets Relation and Value (and no Body); verify_by defaults to 90 days.
type addRequest struct {
	SubjectKind string          `json:"subject_kind"`
	SubjectID   string          `json:"subject_id"`
	Body        string          `json:"body"`
	ExpiresAt   time.Time       `json:"expires_at"`
	Relation    string          `json:"relation"`
	Value       json.RawMessage `json:"value"`
	Audience    []string        `json:"audience"`
	VerifyBy    time.Time       `json:"verify_by"`
}

// DefaultListLimit is the page size of a claims listing without a limit.
const DefaultListLimit = 100

// NextCursorHeader carries the cursor of the next page of a claims listing; it is absent on the last page.
const NextCursorHeader = "X-Next-Cursor"

type relationListResponse struct {
	Notes      []Response `json:"notes"`
	Count      int        `json:"count"`
	Truncated  bool       `json:"truncated"`
	NextCursor string     `json:"next_cursor,omitempty"`
}

// List returns unexpired rows, newest first. Any signed-in user, except
// claims=proposed, which is an admin's session only. Four forms:
//   - subject_kind and subject_id (asset or finding): that subject's plain notes;
//   - relation=<relation>: that relation's rows across subjects, optionally
//     narrowed by subject_kind and subject_id, paged by limit and cursor;
//   - claims=all: every claim relation, optionally narrowed by subject_kind
//     and subject_id, paged by limit (1 to 200, default 100) and cursor; the
//     next page's cursor is in the X-Next-Cursor header;
//   - claims=proposed: the agents' claim proposals awaiting review, each with the
//     declared claims it contradicts.
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var rows []Evaluated
	var err error
	if q.Get("claims") == "proposed" {
		h.listProposals(w, r)
		return
	}
	if q.Get("claims") == "" && q.Get("relation") == "" && (q.Has("limit") || q.Has("cursor")) {
		errs.WriteHTTPError(w, errs.InvalidInput("limit and cursor apply to claims=all or relation"))
		return
	}
	if q.Get("relation") != "" && q.Get("claims") == "" {
		limit := MaxListRows
		if raw := q.Get("limit"); raw != "" {
			var err error
			limit, err = strconv.Atoi(raw)
			if err != nil {
				writeInputError(w, ErrInvalidLimit)
				return
			}
		}
		rows, next, err := h.svc.ListRelationPage(r.Context(), q.Get("relation"), q.Get("subject_kind"), q.Get("subject_id"), q.Get("cursor"), limit)
		if writeInputError(w, err) {
			return
		}
		if err != nil {
			log.FromContext(r.Context()).Error().Err(err).Msg("list notes failed")
			errs.WriteHTTPError(w, errs.Internal("failed to list notes"))
			return
		}
		out := make([]Response, len(rows))
		for i, row := range rows {
			out[i] = NewResponse(row, IsReviewer(r.Context()))
		}
		writeJSON(r.Context(), w, http.StatusOK, relationListResponse{Notes: out, Count: len(out), Truncated: next != "", NextCursor: next})
		return
	}
	switch {
	case q.Get("claims") != "":
		rows, err = h.listClaims(w, r)
		if rows == nil && err == nil {
			return
		}
	default:
		var notes []Note
		notes, err = h.svc.ForSubject(r.Context(), q.Get("subject_kind"), q.Get("subject_id"))
		for _, n := range notes {
			rows = append(rows, Evaluated{Note: n})
		}
	}
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("list notes failed")
		errs.WriteHTTPError(w, errs.Internal("failed to list notes"))
		return
	}
	detail := IsReviewer(r.Context())
	out := make([]Response, len(rows))
	for i, n := range rows {
		out[i] = NewResponse(n, detail)
	}
	writeJSON(r.Context(), w, http.StatusOK, out)
}

// listClaims serves claims=all. It writes the cursor header on success; a
// request it refuses it answers itself and returns nil rows and a nil error.
func (h *Handler) listClaims(w http.ResponseWriter, r *http.Request) ([]Evaluated, error) {
	q := r.URL.Query()
	limit := DefaultListLimit
	switch {
	case q.Get("claims") != "all":
		errs.WriteHTTPError(w, errs.InvalidInput("claims must be all"))
		return nil, nil
	case q.Get("relation") != "":
		errs.WriteHTTPError(w, errs.InvalidInput("claims=all lists every relation; drop relation or drop claims"))
		return nil, nil
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, ErrInvalidLimit
		}
		limit = n
	}
	rows, next, err := h.svc.ListClaims(r.Context(), q.Get("subject_kind"), q.Get("subject_id"), q.Get("cursor"), limit)
	if err != nil {
		return nil, err
	}
	if next != "" {
		w.Header().Set(NextCursorHeader, next)
	}
	if rows == nil {
		rows = []Evaluated{}
	}
	return rows, nil
}

// listProposals serves claims=proposed, by default the proposals of agents and
// imports; origin=file lists the leads read from repo files instead, apart so that
// they cannot push the others out of the page. The proposals name the credentials that
// made them and every claim they contradict, so only an unlimited admin session
// reads them: the service refuses an API key, and a credential limited to some
// accounts would see claims outside them.
func (h *Handler) listProposals(w http.ResponseWriter, r *http.Request) {
	if u, ok := auth.UserFromContext(r.Context()); !ok || u.Role != auth.RoleAdmin {
		errs.WriteHTTPError(w, errs.Forbidden("reviewing proposals needs the admin role"))
		return
	}
	if _, scoped := estatescope.From(r.Context()); scoped {
		errs.WriteHTTPError(w, errs.Forbidden("proposals cover every account, so a credential limited to some accounts cannot read them"))
		return
	}
	if r.URL.Query().Has("limit") || r.URL.Query().Has("cursor") || r.URL.Query().Has("relation") {
		errs.WriteHTTPError(w, errs.InvalidInput("claims=proposed takes no limit, cursor or relation"))
		return
	}
	origin := r.URL.Query().Get("origin")
	if origin != "" && origin != "agent" && origin != "file" {
		errs.WriteHTTPError(w, errs.InvalidInput("origin must be agent or file"))
		return
	}
	views, err := h.svc.Proposals(r.Context(), origin == "file")
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("list proposals failed")
		errs.WriteHTTPError(w, errs.Internal("failed to list proposals"))
		return
	}
	out := make([]Response, len(views))
	for i, v := range views {
		out[i] = NewResponse(v.Evaluated, true)
		for _, c := range v.Conflicts {
			out[i].Conflicts = append(out[i].Conflicts, NewResponse(Evaluated{Note: c}, true))
		}
	}
	writeJSON(r.Context(), w, http.StatusOK, out)
}

// Add attaches a note to an asset or a finding. Admin-only (gated by the
// router). The author is taken from the session, never the request body. On an
// API key the note is stored proposed and may last at most 30 days.
func (h *Handler) Add(w http.ResponseWriter, r *http.Request) {
	var req addRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with subject_kind, subject_id, expires_at (RFC 3339) and body, or relation and value"))
		return
	}
	n, err := h.svc.Add(r.Context(), NewNote{
		SubjectKind: req.SubjectKind, SubjectID: req.SubjectID, Body: req.Body,
		Author: actor(r), ExpiresAt: req.ExpiresAt,
		Relation: req.Relation, Value: req.Value, Audience: req.Audience, VerifyBy: req.VerifyBy,
	})
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("add note failed")
		errs.WriteHTTPError(w, errs.Internal("failed to add note"))
		return
	}
	writeJSON(r.Context(), w, http.StatusCreated, NewResponse(h.evaluated(r.Context(), n), true))
}

// evaluated labels a note with its use. A failed read leaves the label out:
// the note is already stored, and no label reads as unknown, never as "answer".
func (h *Handler) evaluated(ctx context.Context, n Note) Evaluated {
	e, err := h.svc.Evaluate(ctx, n)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("note_id", n.ID).Msg("note: use label unavailable")
		return Evaluated{Note: n}
	}
	return e
}

type confirmRequest struct {
	IfHash string `json:"if_hash"`
	// Audience is who the accepted claim is shown to; absent keeps the claim's own.
	Audience *[]string `json:"audience"`
}

// Confirm marks a proposed note as vouched for by the signed-in admin, or
// accepts a proposed claim: the body names the content_hash that was reviewed
// (if_hash) and may choose the audience it is shown to (audience), and an admin
// cannot accept what their own credential proposed.
// Session-only: the router refuses an API key (and audits it); the service
// refuses one too.
func (h *Handler) Confirm(w http.ResponseWriter, r *http.Request) {
	var req confirmRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with if_hash, or empty for a plain note"))
		return
	}
	var audience []string
	if req.Audience != nil {
		audience = append([]string{}, *req.Audience...)
	}
	n, err := h.svc.Accept(r.Context(), r.PathValue("id"), actor(r), req.IfHash, audience)
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("confirm note failed")
		errs.WriteHTTPError(w, errs.Internal("failed to confirm note"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewResponse(h.evaluated(r.Context(), n), true))
}

// Delete removes a note. Admin-only and session-only: the router refuses an API
// key, so an agent cannot remove a person's note.
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	err := h.svc.Delete(r.Context(), r.PathValue("id"), actor(r))
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("delete note failed")
		errs.WriteHTTPError(w, errs.Internal("failed to delete note"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeInputError maps a domain error the caller can act on to its RFC 9457
// response and reports whether it wrote one.
func writeInputError(w http.ResponseWriter, err error) bool {
	var out error
	var invalid InvalidClaimError
	var kind SubjectKindError
	switch {
	case err == nil:
		return false
	case errors.As(err, &invalid):
		out = errs.InvalidInput(invalid.Detail)
	case errors.Is(err, ErrInvalidRelation):
		out = errs.InvalidInput("relation must be note, deploys_from, module_source, accountable_team, reviewers, runbook, tracker, escalation, ground_rule or environment")
	case errors.Is(err, ErrTooManyClaims):
		out = errs.Conflict("this subject, or the estate as a whole, already has the maximum number of claims (50 per subject, 2000 in all); delete one or wait for one to expire")
	case errors.Is(err, ErrInvalidCursor):
		out = errs.InvalidInput("cursor is not one a previous page returned")
	case errors.Is(err, ErrInvalidLimit):
		out = errs.InvalidInput("limit must be between 1 and 200")
	case errors.Is(err, ErrClaimNeedsPerson):
		out = errs.Forbidden("a claim can only be declared from a signed-in session, not an API key")
	case errors.Is(err, ErrNotFound):
		out = errs.NotFound("note not found")
	case errors.Is(err, ErrOwnProposal):
		out = errs.Forbidden("you own the credential that proposed this claim, so you cannot accept it; ask another admin to review it, or reject it")
	case errors.Is(err, ErrReviewerUnidentified):
		out = errs.Forbidden("this proposal can only be accepted by an identified admin session other than the proposer's owner")
	case errors.Is(err, ErrIfHashRequired):
		out = errs.InvalidInput("if_hash is required to accept a claim: send the content_hash you reviewed")
	case errors.Is(err, ErrHashMismatch):
		out = errs.Conflict("the claim is not the one you reviewed; reload it and review it again")
	case errors.Is(err, ErrNeedsPerson):
		out = errs.Forbidden("a note can only be confirmed or deleted from a signed-in session, not an API key")
	case errors.Is(err, ErrTooManyNotes):
		out = errs.Conflict("this subject already has the maximum of 20 notes; delete one or wait for one to expire")
	case errors.Is(err, ErrTooManyAgentNotes):
		out = errs.Conflict("agents already have the maximum of 5000 unexpired notes; delete some or wait for them to expire")
	case errors.As(err, &kind):
		out = errs.InvalidInput("subject_kind must be " + kind.Valid)
	case errors.Is(err, ErrInvalidSubjectKind):
		out = errs.InvalidInput("subject_kind must be asset or finding")
	case errors.Is(err, ErrMissingSubjectID):
		out = errs.InvalidInput("subject_id is required")
	case errors.Is(err, ErrSubjectIDTooLong):
		out = errs.InvalidInput("subject_id may be at most 512 bytes")
	case errors.Is(err, ErrInvalidText):
		out = errs.InvalidInput("subject_id and body must be valid UTF-8 without NUL bytes")
	case errors.Is(err, ErrEmptyBody):
		out = errs.InvalidInput("body is required")
	case errors.Is(err, ErrBodyTooLong):
		out = errs.InvalidInput("body may be at most 2000 characters")
	case errors.Is(err, ErrMissingExpiry):
		out = errs.InvalidInput("expires_at is required: every note must expire")
	case errors.Is(err, ErrExpiryInPast):
		out = errs.InvalidInput("expires_at must be in the future")
	case errors.Is(err, ErrExpiryTooFar):
		out = errs.InvalidInput("expires_at may be at most 365 days away")
	case errors.Is(err, ErrAgentExpiryTooFar):
		out = errs.InvalidInput("expires_at may be at most 30 days away on an API key")
	default:
		return false
	}
	errs.WriteHTTPError(w, out)
	return true
}

// actor identifies who performed the request, from the session.
func actor(r *http.Request) string {
	if u, ok := auth.UserFromContext(r.Context()); ok {
		if u.Email != "" {
			return u.Email
		}
		return u.ID
	}
	return ""
}

// IsReviewer reports whether the request is an admin on a signed-in session: the
// only reader who is shown which credential proposed a claim and what it cited.
func IsReviewer(ctx context.Context) bool {
	u, ok := auth.UserFromContext(ctx)
	return ok && u.Role == auth.RoleAdmin && !viaAPIKey(ctx)
}

// NewResponse shapes a note for the wire. detail adds the proposal's evidence,
// the credential that proposed it and its citations; anyone else gets the claim
// without them.
func NewResponse(e Evaluated, detail bool) Response {
	n := e.Note
	resp := Response{
		ID: n.ID, SubjectKind: n.SubjectKind, SubjectID: n.SubjectID, Body: n.Body,
		Author: n.Author, AuthorKind: n.AuthorKind, Status: n.Status,
		CreatedAt: n.CreatedAt, ExpiresAt: n.ExpiresAt, ConfirmedBy: n.ConfirmedBy,
		Relation: n.Relation, Value: n.Value, Audience: n.Audience, Use: e.Use,
	}
	if resp.Relation == "" {
		resp.Relation = RelationNote
	}
	if len(resp.Value) == 0 {
		resp.Value = json.RawMessage("{}")
	}
	if resp.Audience == nil {
		resp.Audience = []string{}
	}
	if !n.ConfirmedAt.IsZero() {
		at := n.ConfirmedAt
		resp.ConfirmedAt = &at
	}
	if !n.VerifyBy.IsZero() {
		at := n.VerifyBy
		resp.VerifyBy = &at
	}
	resp.ContentHash = n.ContentHash
	resp.Origin, resp.Anchor = n.Origin, n.Anchor
	if !n.VerifiedByOutcomeAt.IsZero() {
		at := n.VerifiedByOutcomeAt
		resp.VerifiedByOutcomeAt = &at
	}
	if detail {
		resp.Evidence, resp.CitedByCount = n.Evidence, len(n.Citations)
	}
	if detail && n.Proposer.CredentialID != "" {
		resp.ProposedBy = &ProposedByResponse{
			CredentialID: n.Proposer.CredentialID, CredentialName: n.Proposer.CredentialName,
			Owner: strings.TrimPrefix(n.Author, "mcp:"),
		}
	}
	if c := e.Check; c != nil {
		resp.Check = &CheckResponse{State: c.State, Reason: c.Reason, CheckedAt: c.CheckedAt}
		if !c.ChangedAt.IsZero() {
			at := c.ChangedAt
			resp.Check.ChangedAt = &at
		}
	}
	return resp
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}
