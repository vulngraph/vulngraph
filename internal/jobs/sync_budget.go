// Sync time budget: collection gets its own deadline so the write phase
// (diff, overlay, load-set marker, upserts, reconcile) always has time left.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// syncJobTimeout is the River timeout of one sync. River starts it inside the
// capacity middleware, after admission, so it runs from the moment Work starts.
const syncJobTimeout = 30 * time.Minute

// syncWriteReserve is held back from collection for everything after it: two
// inventory write budgets (asset.assetWriteBudget, 5m each: the asset upsert and
// the edge/overlay writes) of headroom for the diff, load-set marker,
// findings record and reconcile.
const syncWriteReserve = 10 * time.Minute

// errCollectionBudget is the cause of a collection context that ran out of its
// own budget, as opposed to the job being cancelled or timing out.
var errCollectionBudget = errors.New("collection exceeded its time budget")

// maxUnreadNamed bounds how many unread scopes the connector's note names.
const maxUnreadNamed = 5

// collectionDeadline is when collection must stop: the job's deadline less the
// write reserve. A ctx without a deadline (a direct call, not River) is given
// syncJobTimeout from now. A deadline shorter than the reserve itself would
// leave collection no time at all, so every sweep would be cut and partial;
// then a third of the remaining time is reserved instead.
func collectionDeadline(ctx context.Context, now time.Time) time.Time {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = now.Add(syncJobTimeout)
	}
	if cut := deadline.Add(-syncWriteReserve); cut.After(now) {
		return cut
	}
	return deadline.Add(-deadline.Sub(now) / 3)
}

// collectWithinBudget runs the collector until deadline. A collection cut off
// by the deadline that still returned a result is flagged Partial, exactly as
// if the collector had skipped the unread scopes itself, and note says why. One
// that returned an error is a failure naming the budget, written nowhere.
func collectWithinBudget(ctx context.Context, deadline time.Time, phases *syncPhases, collector collect.Collector, cfg map[string]string, recorded *recordedFindings, rec findingRecorder, carrier SuppressionCarrier, connectorID string) (res collect.Result, streamed streamedFindings, note string, err error) {
	collectCtx, cancel := context.WithDeadlineCause(ctx, deadline, errCollectionBudget)
	defer cancel()
	started := time.Now()
	budget := time.Until(deadline).Round(time.Second)
	res, streamed, err = collectInventory(ctx, collectCtx, collector, cfg, recorded, rec, carrier, connectorID)
	phases.collect = time.Since(started)
	phases.scopes = res.ScopeDurations
	if !errors.Is(context.Cause(collectCtx), errCollectionBudget) {
		return res, streamed, "", err
	}
	if err != nil {
		return collect.Result{ProvenCapabilities: res.ProvenCapabilities}, streamed, "", fmt.Errorf("%w (%s): %w", errCollectionBudget, budget, err)
	}
	res.Partial = true
	return res, streamed, budgetNote(budget, res.UnreadScopes), nil
}

// unreadScopeStore keeps the scopes each connector's last sweep left unread
// (connector.Service).
type unreadScopeStore interface {
	UnreadScopes(ctx context.Context, connectorID string) ([]string, error)
	RecordUnreadScopes(ctx context.Context, connectorID string, scopes []string, at time.Time) error
}

// withUnreadScopes returns a copy of cfg carrying the scopes the connector's
// last sweep left unread (collect.UnreadScopesConfigKey), so the collector
// starts with them. Kept across worker restarts, unlike anything the
// collector could hold itself. A read failure only loses that order: the
// sweep runs in its plain order, and what it leaves unread is reported as
// ever.
func withUnreadScopes(ctx context.Context, store unreadScopeStore, connectorID string, cfg map[string]string) map[string]string {
	scopes, err := store.UnreadScopes(ctx, connectorID)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("connector_id", connectorID).
			Msg("sync: last sweep's unread scopes unreadable — collecting in the plain order")
		return cfg
	}
	if len(scopes) == 0 {
		return cfg
	}
	out := maps.Clone(cfg)
	out[collect.UnreadScopesConfigKey] = strings.Join(scopes, ",")
	return out
}

// recordUnreadScopes stores what this sweep left unread for the next one,
// clearing the last sweep's when this one read everything. It writes only when
// there is something to store or clear, so a connector whose sweeps finish
// costs no write. A failure leaves the last sweep's list, which the next
// sweep reads first instead: a scheduling order, not a claim about the
// inventory.
func recordUnreadScopes(ctx context.Context, store unreadScopeStore, connectorID string, cfg map[string]string, unread []string) {
	if len(unread) == 0 && cfg[collect.UnreadScopesConfigKey] == "" {
		return
	}
	if err := store.RecordUnreadScopes(ctx, connectorID, unread, time.Now()); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("connector_id", connectorID).
			Msg("sync: recording unread scopes failed — the next sweep starts with the previous sweep's")
	}
}

func budgetNote(budget time.Duration, unread []string) string {
	note := fmt.Sprintf("collection exceeded its time budget (%s)", budget)
	if len(unread) == 0 {
		return note + "; the inventory is incomplete"
	}
	named := unread[:min(len(unread), maxUnreadNamed)]
	note += fmt.Sprintf("; %d scopes not read: %s", len(unread), strings.Join(named, ", "))
	if len(unread) > len(named) {
		note += ", ..."
	}
	return note
}

// syncPhases is how long each phase of one sync took, logged once when the sync
// ends, successful or not, so a slow account can be diagnosed.
type syncPhases struct {
	collect, diff, write time.Duration
	scopes               map[string]time.Duration
}

// time adds the time until the returned func is called to *d.
func (p *syncPhases) time(d *time.Duration) func() {
	started := time.Now()
	return func() { *d += time.Since(started) }
}

func (p *syncPhases) log(logger *zerolog.Logger, connectorID string, started time.Time) {
	scopes := zerolog.Dict()
	for name, d := range p.scopes {
		scopes.Dur(name, d)
	}
	logger.Info().Str("connector_id", connectorID).
		Dur("collect", p.collect).Dur("diff", p.diff).Dur("write", p.write).
		Dur("total", time.Since(started)).Dict("collect_scopes", scopes).
		Msg("connector sync phases")
}
