package govern

import (
	"net/http"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// QueueSummaryResponse is GET /api/queue/summary: the open queue's two counts,
// for a reader that shows the numbers and not the queue, with how many
// pending decisions they cover (QueueResponse's truncated and counts). When
// the scan was cut, both counts cover only the decisions it read, so they are
// floors, and ProposalsLowerBound and VerdictsLowerBound say so.
type QueueSummaryResponse struct {
	Proposals           int  `json:"proposals"`
	ProposalsLowerBound bool `json:"proposals_lower_bound"`
	Verdicts            int  `json:"verdicts"`
	VerdictsLowerBound  bool `json:"verdicts_lower_bound"`
	Truncated           bool `json:"truncated"`
	DecisionsTotal      int  `json:"decisions_total"`
	DecisionsRead       int  `json:"decisions_read"`
}

// QueueSummary counts the decisions awaiting a human governor without sending
// them. Route: GET /api/queue/summary. It reads the same queue as Queue, so a
// failure is an error, never a zero count.
func (h *Handler) QueueSummary(w http.ResponseWriter, r *http.Request) {
	queue, err := h.svc.Queue(r.Context(), "")
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("governor queue summary failed")
		errs.WriteHTTPError(w, errs.Internal("failed to load the decision queue"))
		return
	}
	s := SummarizeQueue(queue.Items)
	cut := queue.Truncated()
	writeJSON(r.Context(), w, http.StatusOK, QueueSummaryResponse{
		Proposals: s.Proposals, ProposalsLowerBound: cut, Verdicts: s.Verdicts, VerdictsLowerBound: cut,
		Truncated: cut, DecisionsTotal: queue.DecisionsTotal, DecisionsRead: queue.DecisionsRead})
}
