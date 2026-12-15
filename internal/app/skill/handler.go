package skill

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// maxRequestBytes bounds an install request: the largest SKILL.md, JSON-escaped, with room to spare.
const maxRequestBytes = 128 * 1024

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

type appliesToResponse struct {
	CheckIDs   []string `json:"check_ids"`
	AssetTypes []string `json:"asset_types"`
	Relations  []string `json:"relations"`
}

type skillResponse struct {
	Name          string            `json:"name"`
	Description   string            `json:"description"`
	Version       string            `json:"version"`
	Digest        string            `json:"digest"`
	Source        string            `json:"source"`
	Enabled       bool              `json:"enabled"`
	Required      bool              `json:"required"`
	Revision      int               `json:"revision"`
	InstalledBy   string            `json:"installed_by"`
	InstalledAt   *time.Time        `json:"installed_at"`
	AppliesTo     appliesToResponse `json:"applies_to"`
	RequiresTools []string          `json:"requires_tools"`
	// Problem is set when the stored text no longer parses; the skill is not served.
	Problem string `json:"problem,omitempty"`
}

type versionResponse struct {
	Revision    int       `json:"revision"`
	Version     string    `json:"version"`
	Digest      string    `json:"digest"`
	InstalledBy string    `json:"installed_by"`
	InstalledAt time.Time `json:"installed_at"`
}

// detailResponse is one skill with its body as text and its stored revisions.
type detailResponse struct {
	skillResponse
	Body     string            `json:"body"`
	Versions []versionResponse `json:"versions"`
}

type installResponse struct {
	detailResponse
	// Change is new, update or unchanged.
	Change string `json:"change"`
}

type previewResponse struct {
	detailResponse
	Change        string `json:"change"`
	CurrentDigest string `json:"current_digest"`
}

type contentRequest struct {
	Content  string `json:"content"`
	IfDigest string `json:"if_digest"`
	// ExpectedDigest is the current_digest the preview returned; empty for a new skill.
	ExpectedDigest string `json:"expected_digest"`
	Enabled        bool   `json:"enabled"`
	Required       bool   `json:"required"`
}

type flagsRequest struct {
	// IfDigest is the digest of the revision reviewed; needed to turn a flag on.
	IfDigest string `json:"if_digest"`
	Enabled  *bool  `json:"enabled"`
	Required *bool  `json:"required"`
}

// List returns every skill without its body. Any signed-in user.
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	entries, err := h.svc.List(r.Context())
	if err != nil {
		internalError(w, r, err, "failed to list skills")
		return
	}
	out := make([]skillResponse, len(entries))
	for i, e := range entries {
		out[i] = toSkillResponse(e)
	}
	writeJSON(r.Context(), w, http.StatusOK, out)
}

// Get returns one skill with its body and revisions. Any signed-in user.
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	d, err := h.svc.Get(r.Context(), r.PathValue("name"))
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		internalError(w, r, err, "failed to get skill")
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, toDetailResponse(d.Entry, d.Versions))
}

// Preview validates a SKILL.md and says what installing it would do, with its
// digest, so a person can confirm exactly what they read. It writes nothing.
func (h *Handler) Preview(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeContent(w, r)
	if !ok {
		return
	}
	p, err := h.svc.Preview(r.Context(), req.Content)
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		internalError(w, r, err, "failed to preview skill")
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, previewResponse{
		detailResponse: toDetailResponse(Entry{Skill: p.Skill, Source: SourceEstate}, nil),
		Change:         p.Change, CurrentDigest: p.CurrentDigest,
	})
}

// Install stores a skill, or a new revision of one. A new skill answers 201, an
// update 200, and the content the skill already has 200 with change unchanged.
func (h *Handler) Install(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeContent(w, r)
	if !ok {
		return
	}
	e, change, err := h.svc.Install(r.Context(), InstallInput(req))
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		internalError(w, r, err, "failed to install skill")
		return
	}
	status := http.StatusOK
	if change == ChangeNew {
		status = http.StatusCreated
	}
	writeJSON(r.Context(), w, status, installResponse{detailResponse: toDetailResponse(e, nil), Change: change})
}

// SetFlags enables or disables a skill, or marks it required. Admin and session only.
func (h *Handler) SetFlags(w http.ResponseWriter, r *http.Request) {
	var req flagsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBytes)).Decode(&req); err != nil || (req.Enabled == nil && req.Required == nil) {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with enabled and/or required"))
		return
	}
	e, err := h.svc.SetFlags(r.Context(), r.PathValue("name"), req.Enabled, req.Required, req.IfDigest)
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		internalError(w, r, err, "failed to update skill")
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, toSkillResponse(e))
}

// Delete removes an installed skill from use. Admin and session only.
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	err := h.svc.Delete(r.Context(), r.PathValue("name"))
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		internalError(w, r, err, "failed to delete skill")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func decodeContent(w http.ResponseWriter, r *http.Request) (contentRequest, bool) {
	var req contentRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBytes)).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with content (the SKILL.md text), and for an install if_digest, enabled and required"))
		return req, false
	}
	return req, true
}

func internalError(w http.ResponseWriter, r *http.Request, err error, msg string) {
	log.FromContext(r.Context()).Error().Err(err).Msg(msg)
	errs.WriteHTTPError(w, errs.Internal(msg))
}

// writeInputError maps a domain error the caller can act on to its RFC 9457
// response and reports whether it wrote one.
func writeInputError(w http.ResponseWriter, err error) bool {
	var invalid InvalidError
	var out error
	switch {
	case err == nil:
		return false
	case errors.As(err, &invalid):
		out = errs.InvalidInput(invalid.Detail)
	case errors.Is(err, ErrNeedsPerson):
		out = errs.Forbidden("a skill can only be installed, changed or deleted from a signed-in session, not an API key")
	case errors.Is(err, ErrNotFound):
		out = errs.NotFound("skill not found")
	case errors.Is(err, ErrBuiltin):
		out = errs.Conflict("a built-in skill ships with the release: it cannot be replaced, changed or deleted")
	case errors.Is(err, ErrStale):
		out = errs.Conflict("the skill changed since you reviewed it (another install or a delete got there first); preview it again")
	case errors.Is(err, ErrDigestMismatch):
		out = errs.Conflict("if_digest must be the sha256 digest of the content being installed, and turning on enabled or required needs the digest of the revision you reviewed; preview it, read it, and send the digest it shows")
	case errors.Is(err, ErrTooManySkills):
		out = errs.Conflict("the maximum number of installed skills is reached; delete one first")
	case errors.Is(err, ErrUnknownTool):
		out = errs.InvalidInput("requires_tools names a tool this server does not serve")
	default:
		return false
	}
	errs.WriteHTTPError(w, out)
	return true
}

func toSkillResponse(e Entry) skillResponse {
	resp := skillResponse{
		Name: e.Name, Description: e.Description, Version: e.Version, Digest: e.Digest, Source: e.Source,
		Enabled: e.Enabled, Required: e.Required, Revision: e.Revision, InstalledBy: e.InstalledBy,
		AppliesTo: appliesToResponse{
			CheckIDs: nonNil(e.AppliesTo.CheckIDs), AssetTypes: nonNil(e.AppliesTo.AssetTypes), Relations: nonNil(e.AppliesTo.Relations),
		},
		RequiresTools: nonNil(e.RequiresTools), Problem: e.Problem,
	}
	if !e.InstalledAt.IsZero() {
		at := e.InstalledAt
		resp.InstalledAt = &at
	}
	return resp
}

func toDetailResponse(e Entry, versions []Record) detailResponse {
	out := detailResponse{skillResponse: toSkillResponse(e), Body: e.Body, Versions: make([]versionResponse, len(versions))}
	for i, v := range versions {
		out.Versions[i] = versionResponse{Revision: v.Revision, Version: v.Version, Digest: v.Digest, InstalledBy: v.InstalledBy, InstalledAt: v.InstalledAt}
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func writeJSON(ctx context.Context, w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("write response failed")
	}
}
