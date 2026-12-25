package findingctx

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// requeueNotAllowed is the NotRequeuedReason of a stale plan read by a
// credential that may not spend an LLM call: only an admin's or a signed-in
// session's read queues one.
const requeueNotAllowed = "this read does not queue a fresh decision: an API key or agent read never spends an LLM call; an admin's or a signed-in session's read of this finding queues one"

// markStale withholds the plan of an entry decided under an older reasoning
// logic version, and queues a fresh decision for it when one can be made. A
// finding whose inputs never change is never re-decided on its own, so its
// plan outlives every version bump: one decided before privilege tiers were
// shown to the model says "the role is not privileged" beside a tier the same
// page calls unknown. The text is kept under the stale fields with the
// version it was decided under; the summary and rationale a reader takes as
// current are empty until the new decision lands.
//
// A finding the decide worker would refuse (resolved, suppressed, alert-only,
// below the reasoning threshold, no LLM configured) is not queued, and
// NotRequeuedReason says which: queueing it would read "queued" forever. A
// read that may not spend an LLM call (allowed false) queues nothing either.
// A failed requeue leaves Requeued false with the reason.
func (s *Service) markStale(ctx context.Context, f finding.Finding, r *Reasoning, e reasoncache.Entry, suppressed, allowed bool) {
	if !e.Stale() {
		return
	}
	r.Stale, r.LogicVersion, r.CurrentLogicVersion = true, e.LogicVersion, reasoncache.LogicVersion
	r.StaleSummary, r.StaleRationale, r.Summary, r.Rationale = r.Summary, r.Rationale, "", ""
	r.StaleReason = staleReason(e.LogicVersion)
	if why := s.notRedecidable(f, suppressed); why != "" {
		r.NotRequeuedReason = why
		return
	}
	if !allowed {
		r.NotRequeuedReason = requeueNotAllowed
		return
	}
	if err := s.requeue.RequeueDecide(ctx, f); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("finding_id", f.ID).Msg("findingctx: requeueing a stale decision failed")
		r.NotRequeuedReason = "queueing a fresh decision failed (the decision queue may be full); a later read tries again"
		return
	}
	r.Requeued = true
}

// notRedecidable says why the decide worker would not decide f again, as
// jobs.RespondWorker.current refuses it, or "" when it would.
func (s *Service) notRedecidable(f finding.Finding, suppressed bool) string {
	switch {
	case s.requeue == nil || !s.reasoning:
		return "no LLM is configured, so it cannot be decided again"
	case f.AlertOnly():
		return "an alert-only finding is never decided again"
	case f.Resolved():
		return "the finding is resolved, so it is not decided again"
	case suppressed:
		return "the finding is suppressed, so it is not decided again"
	case f.Score < enrich.ThresholdPipeline:
		return fmt.Sprintf("its score %d is below the reasoning threshold %d, so it is not decided again", f.Score, enrich.ThresholdPipeline)
	}
	return ""
}

func staleReason(version string) string {
	decided := "under reasoning logic " + version
	if version == "" {
		decided = "before reasoning logic versions were recorded"
	}
	return fmt.Sprintf("decided %s; the current logic is %s, which may read the evidence differently, so this plan is not the current rationale",
		decided, reasoncache.LogicVersion)
}
