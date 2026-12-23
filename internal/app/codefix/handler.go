package codefix

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// LinkReader lists the pull requests linked to a finding. *Service implements it.
type LinkReader interface {
	LinksFor(ctx context.Context, findingID string) ([]Link, error)
}

// Handler is the people's side of code fixes: the pull requests linked to a
// finding. Agents use the MCP tools.
type Handler struct{ svc LinkReader }

func NewHandler(svc LinkReader) *Handler { return &Handler{svc: svc} }

type linkResponse struct {
	ID           string     `json:"id"`
	Repo         string     `json:"repo"`
	Path         string     `json:"path"`
	PRNumber     int        `json:"pr_number"`
	PRURL        string     `json:"pr_url"`
	Gate         string     `json:"gate"`
	ProposalID   string     `json:"proposal_id,omitempty"`
	LinkedBy     string     `json:"linked_by"`
	LinkedAt     time.Time  `json:"linked_at"`
	State        string     `json:"state"`
	MergedAt     *time.Time `json:"merged_at"`
	MergeCommit  string     `json:"merge_commit,omitempty"`
	Outcome      string     `json:"outcome"`
	OutcomeAt    *time.Time `json:"outcome_at"`
	Flagged      bool       `json:"flagged"`
	OutsideFiles int        `json:"outside_files"`
	// OutsideFilesIncomplete: more files changed than Vulngraph read, so
	// OutsideFiles is a lower bound.
	OutsideFilesIncomplete bool       `json:"outside_files_incomplete"`
	LastPolledAt           *time.Time `json:"last_polled_at"`
	PollError              string     `json:"poll_error,omitempty"`
}

// pollErrorShown is all a viewer learns of a failed poll: the stored reason can
// carry GitHub's wording and the repo's, which a viewer was never given.
const pollErrorShown = "the pull request could not be refreshed from GitHub on the last check"

// mergeRefusedShown is what a viewer learns of a merge that was not the linked
// change: not a failed read, so not "could not be refreshed".
const mergeRefusedShown = "the pull request merged but is not the change that was linked (another branch or other files), so the merge earns no credit"

// shownPollError maps a stored poll error to what a viewer may read.
func shownPollError(stored string) string {
	switch stored {
	case "":
		return ""
	case PollErrTrackingStopped:
		return stored
	}
	if strings.HasPrefix(stored, MergeRefusedPrefix) {
		return mergeRefusedShown
	}
	return pollErrorShown
}

// linkedByShown is who linked it, as a name and not an address: the part of an
// email before the @, or "an admin" when there is none.
func linkedByShown(linkedBy string) string {
	name, _, _ := strings.Cut(linkedBy, "@")
	if name = strings.TrimSpace(name); name == "" || len(name) > 64 {
		return "an admin"
	}
	return name
}

type findingLinksResponse struct {
	Links []linkResponse `json:"links"`
}

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func toLinkResponse(l Link) linkResponse {
	return linkResponse{
		ID: l.ID, Repo: l.Repo, Path: l.Path, PRNumber: l.Number, PRURL: l.URL, Gate: l.Gate, ProposalID: l.ProposalID,
		LinkedBy: linkedByShown(l.LinkedBy), LinkedAt: l.CreatedAt, State: l.State, MergedAt: optTime(l.MergedAt), MergeCommit: l.MergeCommit,
		Outcome: l.Outcome, OutcomeAt: optTime(l.OutcomeAt), Flagged: l.Flagged(), OutsideFiles: l.OutsideFiles,
		OutsideFilesIncomplete: l.OutsideIncomplete, LastPolledAt: optTime(l.LastPolled), PollError: shownPollError(l.PollError),
	}
}

// FindingLinks returns the pull requests linked to a finding. Any signed-in
// user; an account-limited credential gets 403.
func (h *Handler) FindingLinks(w http.ResponseWriter, r *http.Request) {
	links, err := h.svc.LinksFor(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, ErrForbidden):
		errs.WriteHTTPError(w, errs.Forbidden("code fixes are not available to a credential limited to some accounts"))
		return
	case errors.Is(err, ErrNotFound):
		errs.WriteHTTPError(w, errs.NotFound("finding not found"))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("list code-fix links failed")
		errs.WriteHTTPError(w, errs.Internal("list code-fix links failed"))
		return
	}
	out := findingLinksResponse{Links: make([]linkResponse, len(links))}
	for i, l := range links {
		out.Links[i] = toLinkResponse(l)
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(out); err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("write response failed")
	}
}
