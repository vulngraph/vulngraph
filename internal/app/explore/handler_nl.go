package explore

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/vulngraph/vulngraph/internal/llm"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// nlRequest is the body for POST /api/graph/nl.
type nlRequest struct {
	Question string `json:"question"`
	MaxNodes int    `json:"max_nodes,omitempty"`
	MaxEdges int    `json:"max_edges,omitempty"`
}

// nlResponse wraps the graph result plus the generated Cypher so the UI can
// show the analyst exactly what query ran — inspectable and copyable — and the
// model's own reading of the question beside it.
type nlResponse struct {
	graphResultResponse
	GeneratedCypher  string                  `json:"generated_cypher"`
	Interpretation   string                  `json:"interpretation"`
	NotApplied       []unappliedTermResponse `json:"not_applied"`
	UnappliedFilters []unappliedFilterResp   `json:"unapplied_filters"`
	// ConfirmedOnlyExposure: the question asks about internet exposure and the
	// query filters on exposed, which keeps only the confirmed tier.
	ConfirmedOnlyExposure bool `json:"confirmed_only_exposure"`
	// AdminUnconfirmed: on an admin question about AWS roles and users, the
	// principals the identity census counts as unconfirmed admins or with
	// admin not established. Absent otherwise.
	AdminUnconfirmed *adminUnconfirmedResp `json:"admin_unconfirmed,omitempty"`
	// Warnings is the graph-coverage caveat MCP graph_query gives the same
	// answer (PrunedCoverage over NLCoverage): a type the load rule prunes,
	// a type filter the check cannot read, and a query that answers with
	// another type than the question names. Never null.
	Warnings []string `json:"warnings"`
}

type adminUnconfirmedResp struct {
	Known               bool           `json:"known"`
	Unconfirmed         int            `json:"unconfirmed"`
	UnconfirmedByReason map[string]int `json:"unconfirmed_by_reason"`
	Unknown             int            `json:"unknown"`
	UnknownByReason     map[string]int `json:"unknown_by_reason"`
	Note                string         `json:"note,omitempty"`
}

func adminUnconfirmedResponse(a AdminUnconfirmed) *adminUnconfirmedResp {
	unconfirmed, unknown := a.Total()
	out := &adminUnconfirmedResp{Known: a.Known, Unconfirmed: unconfirmed, UnconfirmedByReason: a.Unconfirmed,
		Unknown: unknown, UnknownByReason: a.Unknown, Note: a.Note()}
	if out.UnconfirmedByReason == nil {
		out.UnconfirmedByReason = map[string]int{}
	}
	if out.UnknownByReason == nil {
		out.UnknownByReason = map[string]int{}
	}
	return out
}

type unappliedFilterResp struct {
	Name string `json:"name"`
	Hint string `json:"hint,omitempty"`
}

type unappliedTermResponse struct {
	Term   string `json:"term"`
	Reason string `json:"reason"`
}

// NL handles POST /api/graph/nl — turns a natural-language question into a
// Cypher query via the configured LLM provider and executes it against
// the graph in one step, within the requested (clamped) node/edge caps.
// The response includes the generated Cypher so analysts can see, copy, and
// refine it manually via POST /api/graph/cypher.
func (h *Handler) NL(w http.ResponseWriter, r *http.Request) {
	if h.cypher == nil {
		errs.WriteHTTPError(w, errs.Unavailable("graph engine not available"))
		return
	}
	var req nlRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("request body must be JSON with a question field"))
		return
	}
	if strings.TrimSpace(req.Question) == "" {
		errs.WriteHTTPError(w, errs.InvalidInput("question is required"))
		return
	}

	res, tr, err := h.svc.TranslateAndRunCypher(r.Context(), h.cypher, req.Question, req.MaxNodes, req.MaxEdges)
	if err != nil {
		writeNLError(r.Context(), w, err, req.Question, tr.Cypher)
		return
	}
	notApplied := make([]unappliedTermResponse, 0, len(tr.NotApplied))
	for _, u := range tr.NotApplied {
		notApplied = append(notApplied, unappliedTermResponse(u))
	}
	filters := make([]unappliedFilterResp, 0, len(tr.UnappliedFilters))
	for _, f := range tr.UnappliedFilters {
		filters = append(filters, unappliedFilterResp(f))
	}
	var unconfirmed *adminUnconfirmedResp
	if a := tr.AdminUnconfirmed; a != nil {
		unconfirmed = adminUnconfirmedResponse(*a)
	}
	writeJSON(r.Context(), w, http.StatusOK, nlResponse{
		graphResultResponse:   h.withAddresses(r.Context(), res),
		GeneratedCypher:       tr.Cypher,
		Interpretation:        tr.Interpretation,
		NotApplied:            notApplied,
		UnappliedFilters:      filters,
		ConfirmedOnlyExposure: tr.ConfirmedOnlyExposure,
		AdminUnconfirmed:      unconfirmed,
		Warnings: append([]string{},
			PrunedCoverage(r.Context(), h.inventory, h.cypher, NLCoverage(req.Question, tr.Cypher), assetsPageCount)...),
	})
}

// NL failure messages. Each names what failed and what the person can do, so
// the Ask AI box never reduces a configuration problem to "query failed".
const (
	nlNotConfiguredMsg  = "NL query translation is not configured (set an LLM provider: LLM_PROVIDER/LLM_API_KEY or ANTHROPIC_API_KEY)"
	nlBudgetSpentMsg    = "the monthly AI budget is spent, so no query was generated — an admin can raise LLM_INTERACTIVE_MONTHLY_BUDGET_USD"
	nlBudgetUnknownMsg  = "LLM spend could not be read, so the AI call was refused; try again shortly"
	nlProviderTimeout   = "the AI provider did not answer in time; try again"
	nlProviderFailedMsg = "the AI provider returned an error, so no query was generated — an admin should check the LLM provider settings (details in the server log)"
	nlNotReadOnlyMsg    = "the AI generated a query that is not read-only, so it was not run; rephrase the question"
	nlEngineTimeoutMsg  = "the generated query timed out on the graph engine; ask a narrower question"
	nlRejectedPrefix    = "the generated query could not run on the graph engine: "
	nlRejectedSuffix    = " Rephrase the question, or open the Cypher workbench and edit the query."
)

// writeNLError maps a TranslateAndRunCypher failure to a status and a reason a
// person can act on. The provider's raw error stays in the log: it can carry
// endpoint URLs and account details.
func writeNLError(ctx context.Context, w http.ResponseWriter, err error, question, cypher string) {
	var rej *QueryRejection
	var lim *QueryResourceLimit
	logger := log.FromContext(ctx)
	switch {
	case errors.Is(err, context.Canceled):
		// The person stopped the question or left: there is no one to tell,
		// and nothing failed.
		logger.Debug().Err(err).Msg("nl graph query cancelled by the caller")
	case errors.Is(err, ErrTranslateUnavailable):
		errs.WriteHTTPError(w, errs.InvalidInput(nlNotConfiguredMsg))
	case errors.Is(err, llm.ErrBudgetExceeded):
		logger.Warn().Err(err).Msg("nl graph query refused by the LLM budget")
		errs.WriteHTTPError(w, errs.Unavailable(nlBudgetSpentMsg))
	case errors.Is(err, llm.ErrBudgetUnknown):
		logger.Warn().Err(err).Msg("nl graph query refused: LLM spend unreadable")
		errs.WriteHTTPError(w, errs.Unavailable(nlBudgetUnknownMsg))
	case errors.Is(err, ErrTranslateFailed) && errors.Is(err, context.DeadlineExceeded):
		logger.Warn().Err(err).Str("question", question).Msg("nl graph query: provider timed out")
		errs.WriteHTTPError(w, errs.Timeout(nlProviderTimeout))
	case errors.Is(err, ErrTranslateFailed):
		logger.Error().Err(err).Str("question", question).Msg("nl graph query failed: provider error")
		errs.WriteHTTPError(w, errs.Unavailable(nlProviderFailedMsg))
	case errors.Is(err, ErrGeneratedNotReadOnly):
		logger.Warn().Str("question", question).Str("cypher", cypher).Msg("nl graph query: generated query refused by the read-only guard")
		errs.WriteHTTPError(w, errs.Unprocessable(nlNotReadOnlyMsg))
	case errors.As(err, &rej):
		logger.Warn().Err(err).Str("question", question).Str("cypher", cypher).Msg("nl graph query: engine rejected the generated query")
		errs.WriteHTTPError(w, errs.Unprocessable(nlRejectedPrefix+strings.TrimSuffix(strings.TrimSpace(rej.Reason), ".")+"."+nlRejectedSuffix))
	case errors.As(err, &lim):
		logger.Warn().Err(err).Str("cypher", cypher).Msg("nl graph query exceeded a resource limit")
		errs.WriteHTTPError(w, errs.Unprocessable(cypherLimitMessage(lim.Reason)))
	case writeIfGraphUnavailable(w, err):
	case errors.Is(err, ErrQueryTimeout):
		logger.Warn().Err(err).Str("cypher", cypher).Msg("nl graph query timed out")
		errs.WriteHTTPError(w, errs.Timeout(nlEngineTimeoutMsg))
	default:
		logger.Error().Err(err).Str("question", question).Str("cypher", cypher).Msg("nl graph query failed")
		errs.WriteHTTPError(w, errs.Internal("query failed (details in the server log)"))
	}
}
