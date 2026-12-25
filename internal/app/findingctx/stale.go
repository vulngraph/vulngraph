package findingctx

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// markStale withholds the plan of an entry decided under an older reasoning
// logic version, and queues a fresh decision for it. A finding whose inputs
// never change is never re-decided on its own, so its plan outlives every
// version bump: one decided before privilege tiers were shown to the model
// says "the role is not privileged" beside a tier the same page calls
// unknown. The text is kept under the stale fields with the version it was
// decided under; the summary and rationale a reader takes as current are
// empty until the new decision lands. A failed requeue leaves Requeued false;
// the next read tries again.
func (s *Service) markStale(ctx context.Context, f finding.Finding, r *Reasoning, e reasoncache.Entry) {
	if !e.Stale() {
		return
	}
	r.Stale, r.LogicVersion, r.CurrentLogicVersion = true, e.LogicVersion, reasoncache.LogicVersion
	r.StaleSummary, r.StaleRationale, r.Summary, r.Rationale = r.Summary, r.Rationale, "", ""
	r.StaleReason = staleReason(e.LogicVersion)
	if s.requeue == nil {
		return
	}
	if err := s.requeue.RequeueDecide(ctx, f); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("finding_id", f.ID).Msg("findingctx: requeueing a stale decision failed")
		return
	}
	r.Requeued = true
}

func staleReason(version string) string {
	decided := "under reasoning logic " + version
	if version == "" {
		decided = "before reasoning logic versions were recorded"
	}
	return fmt.Sprintf("decided %s; the current logic is %s, which may read the evidence differently, so this plan is not the current rationale",
		decided, reasoncache.LogicVersion)
}
