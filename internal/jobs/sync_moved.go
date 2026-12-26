package jobs

import (
	"context"
	"errors"

	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// alertStateCarrier reads and records a finding's alert episode
// (*enrichcache.Service, through Deps.EnrichCache).
type alertStateCarrier interface {
	AlertState(ctx context.Context, findingID string) (enrichcache.AlertState, error)
	RecordAlert(ctx context.Context, a enrichcache.AlertState) error
}

// alertCarrierFor keeps a nil cache a nil interface.
func alertCarrierFor(c EnrichCache) alertStateCarrier {
	if c == nil {
		return nil
	}
	return c
}

// movedResources maps each resource id a collector now emits in place of a
// superseded one (collect.TerminalAsset.ReplacedBy) to the id it replaced.
func movedResources(res collect.Result) map[string]string {
	var out map[string]string
	for _, s := range res.Superseded {
		for _, id := range s.ReplacedBy {
			if out == nil {
				out = map[string]string{}
			}
			out[id] = s.ID
		}
	}
	return out
}

// carryMovedFindings hands, for every finding on a re-keyed resource, what its
// predecessor on the old id (DeterministicID(check, old id)) held: an
// unexpired suppression, and the alert episode, so the new finding is not a
// new page. The old finding resolves as resource gone when the superseded id
// retires; without the carry the id change alone would drop an accepted
// exception and page for a finding that did not change. Best-effort, like
// carrySuppressions: a failure is logged, and it is retried only when the
// finding is recorded again; an unchanged CSPM finding is not re-offered, so
// its carry is not retried.
func carryMovedFindings(ctx context.Context, sup SuppressionCarrier, alerts alertStateCarrier, moved map[string]string, found []finding.Finding) {
	if len(moved) == 0 {
		return
	}
	logger := log.FromContext(ctx)
	for _, f := range found {
		old, ok := moved[f.ResourceID]
		if !ok || f.CheckID == "" {
			continue
		}
		from := dbutil.DeterministicID(f.CheckID, old)
		if sup != nil {
			if _, err := sup.CarryForward(ctx, f.ID, from); err != nil {
				logger.Warn().Err(err).Str("finding_id", f.ID).Str("from", from).
					Msg("sync: carrying a suppression to a re-keyed resource's finding failed (retried only if the finding is recorded again)")
			}
		}
		if alerts != nil {
			carryAlertState(ctx, alerts, f.ID, from)
		}
	}
}

// carryAlertState copies from's alert episode to to, unless to has its own.
func carryAlertState(ctx context.Context, alerts alertStateCarrier, to, from string) {
	logger := log.FromContext(ctx)
	switch _, err := alerts.AlertState(ctx, to); {
	case err == nil:
		return
	case !errors.Is(err, enrichcache.ErrNotFound):
		logger.Warn().Err(err).Str("finding_id", to).Msg("sync: re-keyed finding's alert state unreadable; not carried")
		return
	}
	prev, err := alerts.AlertState(ctx, from)
	switch {
	case errors.Is(err, enrichcache.ErrNotFound):
		return
	case err != nil:
		logger.Warn().Err(err).Str("finding_id", from).Msg("sync: superseded finding's alert state unreadable; not carried")
		return
	}
	prev.FindingID = to
	if err := alerts.RecordAlert(ctx, prev); err != nil {
		logger.Warn().Err(err).Str("finding_id", to).Msg("sync: carrying an alert episode to a re-keyed resource's finding failed")
	}
}
