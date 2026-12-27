// Sync time budget: collection gets its own deadline so the write phase
// (diff, overlay, load-set marker, upserts, reconcile) always has time left.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"github.com/vulngraph/vulngraph/internal/app/connector"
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

// maxUnreadNamed bounds how many unread scopes the connector's note names. It
// is far above one connector's region count (about 36 AWS regions plus global
// services), so in practice the note names every unread scope: the operator
// needs the whole list to see what is missing, and the UI expands it.
const maxUnreadNamed = 100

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
	// The deadline is the only cause of a collection the collector itself
	// did not find partial; otherwise its own causes decide.
	if !res.Partial {
		res.BudgetOnly = true
	}
	res.Partial = true
	return res, streamed, budgetNote(budget, cutScopes(res)) + overrunNote(ctx, time.Since(deadline)), nil
}

// collectStopGrace is how long after its deadline a collector may take to
// return before the overrun is named: the requests in flight at the deadline
// end then, and the result is assembled from what was read.
const collectStopGrace = time.Minute

// overrunNote names a collector that kept running well past its deadline, so
// the note says that the budget did not hold rather than only that it ran
// out. The write window is not shortened by it (openWriteWindow).
func overrunNote(ctx context.Context, late time.Duration) string {
	if late <= collectStopGrace {
		return ""
	}
	log.FromContext(ctx).Warn().Dur("late", late).
		Msg("sync: the collector returned long after its collection deadline; its write window still starts now")
	return fmt.Sprintf("; the collector stopped %s after that budget ran out", late.Round(time.Second))
}

// syncPartialCause is the connector's PartialCause for a successful sync:
// set only when the collection was partial for budgets alone (onlyBudget:
// partial, and nothing the sync itself added, such as unread CIEM evidence)
// and made progress, at least one scope read in full. A scope left unread
// that went unread for longer than connector.DefaultStaleAfter (or was never
// read, on a connector older than that) makes it PartialCauseBacklog: the
// budget is still the whole cause and successive sweeps read the least
// recently read scopes first (the collectors' sweep order), but coverage is
// behind the window, so the connector stays partial. It is a backlog only
// while the sweep reads the head of that order: when the least recently read
// scope stays unread past the window (stuckScopes, one repository too big for
// the budget), more sweeps will not reach it, and that is a gap with its own
// note. An unreachable region past the window is a gap too: one an egress rule
// always blocks is never read by another sweep (unreachableSince says since
// when). reads are the scope reads the sweep started from; when they could not
// be loaded the age of every unread scope is unknown, and unknown is not
// progress.
func syncPartialCause(res collect.Result, onlyBudget bool, reads scopeReadTimes, created, now time.Time) connector.PartialCause {
	if !onlyBudget || !res.BudgetOnly || len(res.ReadScopes) == 0 {
		return ""
	}
	if !reads.known && len(res.UnreadScopes) > 0 {
		return ""
	}
	behind := false
	for _, s := range res.UnreadScopes {
		if now.Sub(lastFullRead(reads.at, s, created)) <= connector.DefaultStaleAfter {
			continue
		}
		if slices.Contains(res.UnreachableScopes, s) {
			return ""
		}
		behind = true
	}
	if behind {
		if len(stuckScopes(res, reads, created, now)) > 0 {
			return ""
		}
		return connector.PartialCauseBacklog
	}
	if len(res.UnreachableScopes) > 0 {
		return connector.PartialCauseUnreachable
	}
	return connector.PartialCauseBudget
}

// lastFullRead is when scope was last read in full; a scope never read in
// full counts from the connector's creation.
func lastFullRead(reads map[string]time.Time, scope string, created time.Time) time.Time {
	if last, ok := reads[scope]; ok {
		return last
	}
	return created
}

// scopeReadTimes is when each scope was last read in full, as the sweep
// started from (collect.ScopeReadsConfigKey), and whether they could be
// loaded at all: a scope absent from at is never read only when known.
type scopeReadTimes struct {
	at    map[string]time.Time
	known bool
}

// unreachableSince is the connector's note for regions left unreachable past
// connector.DefaultStaleAfter, which syncPartialCause no longer reads as in
// progress: "region me-south-1 unreachable since <its last full read>", or
// "never read in full". When the read times could not be loaded it says so
// instead of guessing ("region X unreachable; last full read unknown"), and
// says why a budget-limited sync is not counted as progress. Empty when none
// applies.
func unreachableSince(res collect.Result, reads scopeReadTimes, created, now time.Time) string {
	var parts []string
	if !reads.known {
		for _, s := range res.UnreachableScopes {
			parts = append(parts, fmt.Sprintf("region %s unreachable; last full read unknown", s))
		}
		if res.BudgetOnly && len(res.UnreadScopes) > len(res.UnreachableScopes) {
			parts = append(parts, "when the unread parts were last read in full is unknown (the read times could not be loaded), so this sync is not counted as progress")
		}
		return strings.Join(parts, "; ")
	}
	for _, s := range res.UnreachableScopes {
		last, ok := reads.at[s]
		switch {
		case ok && now.Sub(last) > connector.DefaultStaleAfter:
			parts = append(parts, fmt.Sprintf("region %s unreachable since %s (its last full read)", s, last.UTC().Format(time.RFC3339)))
		case !ok && now.Sub(created) > connector.DefaultStaleAfter:
			parts = append(parts, fmt.Sprintf("region %s unreachable and never read in full", s))
		}
	}
	return strings.Join(parts, "; ")
}

// stuckScopes are the scopes at the head of the sweep order (least recently
// read, a never-read scope counting from the connector's creation) that the
// sweep left unread past connector.DefaultStaleAfter while it read none of
// that head: each sweep starts with them and its budget runs out before they
// finish, so further sweeps will not read them either. Unreachable regions
// are left to unreachableSince, and unknown read times decide nothing.
func stuckScopes(res collect.Result, reads scopeReadTimes, created, now time.Time) []string {
	if !reads.known || len(res.UnreadScopes) == 0 {
		return nil
	}
	var head time.Time
	first := true
	for _, s := range slices.Concat(res.ReadScopes, res.UnreadScopes) {
		if slices.Contains(res.UnreachableScopes, s) {
			continue
		}
		if at := lastFullRead(reads.at, s, created); first || at.Before(head) {
			head, first = at, false
		}
	}
	if first || now.Sub(head) <= connector.DefaultStaleAfter {
		return nil
	}
	for _, s := range res.ReadScopes {
		if !lastFullRead(reads.at, s, created).After(head) {
			return nil // the sweep read the head: the rest is a backlog
		}
	}
	var out []string
	for _, s := range res.UnreadScopes {
		if !slices.Contains(res.UnreachableScopes, s) && !lastFullRead(reads.at, s, created).After(head) {
			out = append(out, s)
		}
	}
	return out
}

// maxStuckNamed bounds how many stuck scopes the note names.
const maxStuckNamed = 5

// stuckNote is the connector's note for stuckScopes, "" when none: it says
// that more sweeps will not read them, so the budget alone is not progress.
func stuckNote(res collect.Result, reads scopeReadTimes, created, now time.Time) string {
	stuck := stuckScopes(res, reads, created, now)
	if len(stuck) == 0 {
		return ""
	}
	named := stuck
	if len(named) > maxStuckNamed {
		named = named[:maxStuckNamed]
	}
	since := "never read in full"
	if at, ok := reads.at[stuck[0]]; ok {
		since = "not read in full since " + at.UTC().Format(time.RFC3339)
	}
	more := ""
	if len(stuck) > len(named) {
		more = fmt.Sprintf(" and %d more", len(stuck)-len(named))
	}
	return fmt.Sprintf("%s%s %s: each sync starts with them and its budget runs out before they are read, "+
		"so further syncs will not read them; give the collection more time or leave them out", strings.Join(named, ", "), more, since)
}

// scopeReadStore keeps when each of a connector's scopes was last read in
// full (connector.Service).
type scopeReadStore interface {
	ScopeReads(ctx context.Context, connectorID string) (map[string]time.Time, error)
	RecordScopeReads(ctx context.Context, connectorID string, scopes []string, at time.Time) error
}

// withScopeReads returns a copy of cfg carrying when each of the connector's
// scopes was last read in full (collect.ScopeReadsConfigKey), so the collector
// reads the least recently read first. Kept across worker restarts, unlike
// anything the collector could hold itself. known is false when the read
// times could not be loaded: the sweep runs in its plain order, and the age
// of what it leaves unread is unknown, which syncPartialCause and
// unreachableSince must not read as "never read".
func withScopeReads(ctx context.Context, store scopeReadStore, connectorID string, cfg map[string]string) (out map[string]string, known bool) {
	reads, err := store.ScopeReads(ctx, connectorID)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("connector_id", connectorID).
			Msg("sync: scope read times unreadable — collecting in the plain order, read ages unknown")
		return cfg, false
	}
	if len(reads) == 0 {
		return cfg, true
	}
	out = maps.Clone(cfg)
	out[collect.ScopeReadsConfigKey] = collect.EncodeScopeReads(reads)
	return out, true
}

// recordScopeReads stamps the scopes this sweep read in full as read at at. A
// failure leaves their previous stamps, so they may run early next sweep: a
// scheduling order, not a claim about the inventory.
func recordScopeReads(ctx context.Context, store scopeReadStore, connectorID string, read []string, at time.Time) {
	if len(read) == 0 {
		return
	}
	if err := store.RecordScopeReads(ctx, connectorID, read, at); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("connector_id", connectorID).
			Msg("sync: recording scope reads failed — those scopes keep their previous read times")
	}
}

// cutScopes are the unread scopes the budget note explains: those left unread
// because their endpoints could not be reached have a note of their own.
func cutScopes(res collect.Result) []string {
	var out []string
	for _, s := range res.UnreadScopes {
		if !slices.Contains(res.UnreachableScopes, s) {
			out = append(out, s)
		}
	}
	return out
}

func budgetNote(budget time.Duration, unread []string) string {
	note := fmt.Sprintf("collection exceeded its time budget (%s)", budget)
	if len(unread) == 0 {
		return note + "; the inventory is incomplete"
	}
	named := unread[:min(len(unread), maxUnreadNamed)]
	note += fmt.Sprintf("; %d scopes not read: %s", len(unread), strings.Join(named, ", "))
	if len(unread) > len(named) {
		note += fmt.Sprintf(", and %d more", len(unread)-len(named))
	}
	return note
}

// syncPhases is how long each phase of one sync took, logged once when the sync
// ends, successful or not, so a slow account can be diagnosed.
type syncPhases struct {
	collect, analyze, diff, write time.Duration
	scopes                        map[string]time.Duration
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
		Dur("collect", p.collect).Dur("analyze", p.analyze).Dur("diff", p.diff).Dur("write", p.write).
		Dur("total", time.Since(started)).Dict("collect_scopes", scopes).
		Msg("connector sync phases")
}
