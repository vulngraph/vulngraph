package note

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// SuggestionResponse is one claim an account's own IaC supports.
type SuggestionResponse struct {
	Account    string              `json:"account"`
	Relation   string              `json:"relation"`
	Value      json.RawMessage     `json:"value"`
	Coverage   string              `json:"coverage"`
	Matching   int                 `json:"matching"`
	Total      int                 `json:"total"`
	Exceptions []ExceptionResponse `json:"exceptions"`
}

// ExceptionResponse is an asset that does not match a suggestion.
type ExceptionResponse struct {
	AssetID string `json:"asset_id"`
	Repo    string `json:"repo"`
	Team    string `json:"team,omitempty"`
}

// SuggestionsResponse is GET /api/notes/suggestions.
type SuggestionsResponse struct {
	Suggestions      []SuggestionResponse `json:"suggestions"`
	NextCursor       string               `json:"next_cursor,omitempty"`
	UnreadAccounts   []string             `json:"unread_accounts"`
	SuggestionsKnown bool                 `json:"suggestions_known"`
}

// Suggestions proposes account claims the account's own IaC supports. Admin
// only (gated by the router) and never for a credential limited to some
// accounts: the proposals cover the whole estate. limit is the number of
// accounts read (1 to 50, default 20); cursor is the previous page's next_cursor.
func (h *Handler) Suggestions(w http.ResponseWriter, r *http.Request) {
	if _, scoped := estatescope.From(r.Context()); scoped {
		errs.WriteHTTPError(w, errs.Forbidden("suggestions cover every account, so a credential limited to some accounts cannot read them"))
		return
	}
	q := r.URL.Query()
	limit := DefaultSuggestionAccounts
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			errs.WriteHTTPError(w, errs.InvalidInput("limit must be between 1 and 50"))
			return
		}
		limit = n
	}
	page, err := h.svc.Suggestions(r.Context(), q.Get("cursor"), limit)
	switch {
	case errors.Is(err, ErrInvalidLimit):
		errs.WriteHTTPError(w, errs.InvalidInput("limit must be between 1 and 50"))
		return
	case errors.Is(err, ErrInvalidCursor):
		errs.WriteHTTPError(w, errs.InvalidInput("cursor is not one a previous page returned"))
		return
	case errors.Is(err, ErrSuggestionsUnavailable):
		errs.WriteHTTPError(w, errs.Unavailable("suggestions need the asset inventory, which is not configured"))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Msg("note suggestions failed")
		errs.WriteHTTPError(w, errs.Internal("failed to compute suggestions"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewSuggestionsResponse(page))
}

// NewSuggestionsResponse shapes a page of suggestions for the wire.
func NewSuggestionsResponse(page SuggestionPage) SuggestionsResponse {
	out := SuggestionsResponse{
		Suggestions: make([]SuggestionResponse, len(page.Items)), NextCursor: page.Next,
		UnreadAccounts: append([]string{}, page.Unread...), SuggestionsKnown: len(page.Unread) == 0,
	}
	for i, s := range page.Items {
		out.Suggestions[i] = toSuggestionResponse(s)
	}
	return out
}

func toSuggestionResponse(s Suggestion) SuggestionResponse {
	resp := SuggestionResponse{
		Account: s.Account, Relation: s.Relation, Value: s.Value, Coverage: s.Coverage(),
		Matching: s.Matching, Total: s.Total, Exceptions: make([]ExceptionResponse, len(s.Exceptions)),
	}
	for i, e := range s.Exceptions {
		resp.Exceptions[i] = ExceptionResponse(e)
	}
	return resp
}
