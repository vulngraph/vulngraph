package finding

import (
	"net/http"
	"time"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// SummaryResponse is the wire shape of GET /api/findings/summary, shared with
// the MCP get_findings_summary tool.
type SummaryResponse struct {
	Total      int            `json:"total"`
	BySeverity map[string]int `json:"by_severity"`
	ByBand     map[string]int `json:"by_band"`
	// Unenriched counts findings with no band yet: total minus every band.
	Unenriched int `json:"unenriched"`
	// Owner/environment facets: SummaryNotEnrichedKey is the not-yet-resolved
	// bucket (stored ""), "unowned" the resolved-to-nobody one.
	ByOwner          map[string]int `json:"by_owner"`
	OwnerConfigKnown bool           `json:"owner_config_known"`
	ByEnvironment    map[string]int `json:"by_environment"`
	// ByMustFixClass counts findings per must-fix class; the findings with no
	// class are keyed MustFixClassUnknown, the value the class filter takes.
	ByMustFixClass map[string]int `json:"by_must_fix_class"`
	// QuickWins is the Findings Quick wins tab's count.
	QuickWins int `json:"quick_wins"`
	// RuntimeAlerts are the open runtime sensor alerts, counted apart from
	// the findings above.
	RuntimeAlerts int `json:"runtime_alerts"`
	// StaleLogic is how many findings still serve a verdict computed under an
	// older enrichment logic version; absent when it was not read (or for a
	// source-scoped summary), never 0 in its place.
	StaleLogic *int `json:"stale_logic,omitempty"`
	// ComputedAt is when the counts were read; they can be a few seconds old.
	ComputedAt time.Time `json:"computed_at"`
}

// NewSummaryResponse shapes a Summary for the wire.
func NewSummaryResponse(sum Summary) SummaryResponse {
	resp := SummaryResponse{
		Total: sum.Total, BySeverity: map[string]int{}, ByBand: sum.ByBand, Unenriched: sum.Unenriched,
		ByOwner: namedCounts(sum.ByOwner), OwnerConfigKnown: sum.OwnerConfigKnown, ByEnvironment: namedCounts(sum.ByEnvironment),
		ByMustFixClass: classCounts(sum.ByMustFixClass),
		QuickWins:      sum.QuickWins, StaleLogic: sum.StaleLogic,
		RuntimeAlerts: sum.RuntimeAlerts, ComputedAt: sum.ComputedAt.UTC(),
	}
	for sev, n := range sum.BySeverity {
		resp.BySeverity[string(sev)] = n
	}
	return resp
}

// Summary returns aggregate finding counts for the overview dashboard, optionally
// scoped by ?source=. Route: GET /api/findings/summary.
func (h *Handler) Summary(w http.ResponseWriter, r *http.Request) {
	sum, err := h.svc.Summary(r.Context(), Filter{Source: r.URL.Query().Get("source")})
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("finding summary failed")
		errs.WriteHTTPError(w, errs.Internal("failed to summarise findings"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, NewSummaryResponse(sum))
}

// classCounts is the must-fix facet on the wire: the stored "" bucket is
// named unknown, so it reads and filters as one.
func classCounts(m map[string]int) map[string]int {
	out := make(map[string]int, len(m))
	for c, n := range m {
		if c == "" {
			c = MustFixClassUnknown
		}
		out[c] += n
	}
	return out
}

// SummaryNotEnrichedKey names the owner and environment facets' bucket of
// findings enrichment has not stamped yet (stored ""): a blank key read as an
// unlabelled row. It is not a filter value; list_findings has none for it.
const SummaryNotEnrichedKey = "not_enriched"

// namedCounts is an owner or environment facet on the wire: always an object
// (the contract declares a map, never null), its "" bucket named.
func namedCounts(m map[string]int) map[string]int {
	out := make(map[string]int, len(m))
	for k, n := range m {
		if k == "" {
			k = SummaryNotEnrichedKey
		}
		out[k] += n
	}
	return out
}
