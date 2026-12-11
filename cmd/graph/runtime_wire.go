package main

import (
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/runtimeevent"
)

// runtimeEventService builds the runtime events ingest: per key, 600 requests
// a minute (bursting 1200) charged before the body is read and 600 stored
// events a minute (bursting 1200); container drift detection; and, when
// RUNTIME_EVENT_FINDINGS=critical, alert-only findings from critical events
// sent to the alert channels by a worker job (ADR 103). Off is the default.
func runtimeEventService(getenv func(string) string, repo *runtimeevent.CHRepo, expects runtimeevent.Expectations,
	assets runtimeevent.Assets, audit runtimeevent.Auditor, findings runtimeevent.FindingWriter, alerts runtimeevent.AlertEnqueuer,
) (*runtimeevent.Service, error) {
	mode, err := runtimeevent.ParsePromotionMode(getenv("RUNTIME_EVENT_FINDINGS"))
	if err != nil {
		return nil, fmt.Errorf("runtimeEventService: %w", err)
	}
	return runtimeevent.NewService(repo, assets, audit, auth.NewKeyedLimiter(600, 1200), auth.NewKeyedLimiter(600, 1200)).
		WithDrift(repo).WithPromotion(mode, findings, alerts, expects), nil
}
