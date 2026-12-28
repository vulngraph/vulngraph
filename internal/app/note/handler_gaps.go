package note

import (
	"errors"
	"net/http"

	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// GapResponse is one place agents looked for a fix location and found none.
type GapResponse struct {
	SubjectKind string `json:"subject_kind"`
	SubjectID   string `json:"subject_id"`
	Account     string `json:"account"`
	Lookups     int    `json:"lookups"`
	// Credentials is how many distinct credentials looked it up (at most 8 a day).
	Credentials        int  `json:"credentials"`
	CredentialsAtLeast bool `json:"credentials_at_least"`
	// Suggestion is the deploys_from claim the account's IaC supports, if there is one.
	Suggestion *SuggestionResponse `json:"suggestion"`
}

// GapsResponse is GET /api/notes/gaps.
type GapsResponse struct {
	WindowDays     int           `json:"window_days"`
	MinCredentials int           `json:"min_credentials"`
	Gaps           []GapResponse `json:"gaps"`
	Truncated      bool          `json:"truncated"`
	// SuggestionsKnown is false when the suggestions could not be read: a gap with no suggestion then says nothing.
	SuggestionsKnown bool `json:"suggestions_known"`
}

// Gaps lists where agents asked for an asset's fix location and nothing answered,
// over the last 7 days, for those that at least two distinct credentials asked
// about. Admin session only (gated by the router, and refused here for an API key) and never for a credential limited to
// some accounts: the list covers the whole estate.
func (h *Handler) Gaps(w http.ResponseWriter, r *http.Request) {
	if _, scoped := estatescope.From(r.Context()); scoped {
		errs.WriteHTTPError(w, errs.Forbidden("gaps cover every account, so a credential limited to some accounts cannot read them"))
		return
	}
	if viaAPIKey(r.Context()) {
		errs.WriteHTTPError(w, errs.Forbidden("gaps can only be read from a signed-in session"))
		return
	}
	listing, err := h.svc.Gaps(r.Context())
	switch {
	case errors.Is(err, ErrGapsUnavailable):
		errs.WriteHTTPError(w, errs.Unavailable("knowledge gaps are not configured"))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("note gaps failed")
		errs.WriteHTTPError(w, errs.Internal("failed to list knowledge gaps"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewGapsResponse(listing))
}

// NewGapsResponse shapes the knowledge gaps for the wire.
func NewGapsResponse(listing GapListing) GapsResponse {
	out := GapsResponse{
		WindowDays: int(GapWindow.Hours() / 24), MinCredentials: MinGapCredentials,
		Gaps: make([]GapResponse, len(listing.Gaps)), SuggestionsKnown: listing.SuggestionsKnown, Truncated: listing.Truncated,
	}
	for i, g := range listing.Gaps {
		out.Gaps[i] = GapResponse{
			SubjectKind: g.SubjectKind, SubjectID: g.SubjectID, Account: g.Account,
			Lookups: g.Lookups, Credentials: g.Credentials, CredentialsAtLeast: g.CredentialsAtLeast,
		}
		if g.Suggestion != nil {
			s := toSuggestionResponse(*g.Suggestion)
			out.Gaps[i].Suggestion = &s
		}
	}
	return out
}
