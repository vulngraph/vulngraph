package govern

import (
	"net/http"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// QueueSummaryResponse is GET /api/queue/summary: the open queue's two counts,
// for a reader that shows the numbers and not the queue.
type QueueSummaryResponse struct {
	Proposals int `json:"proposals"`
	Verdicts  int `json:"verdicts"`
}

// QueueSummary counts the decisions awaiting a human governor without sending
// them. Route: GET /api/queue/summary. It reads the same queue as Queue, so a
// failure is an error, never a zero count.
func (h *Handler) QueueSummary(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.Queue(r.Context(), "")
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("governor queue summary failed")
		errs.WriteHTTPError(w, errs.Internal("failed to load the decision queue"))
		return
	}
	s := SummarizeQueue(items)
	writeJSON(r.Context(), w, http.StatusOK, QueueSummaryResponse{Proposals: s.Proposals, Verdicts: s.Verdicts})
}
