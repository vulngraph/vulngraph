package jobs

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// A backfill fills one stored field without re-scoring (ADR 116): a new
// column, or a fix to a field only a backfill computes, reaches the corpus
// as one cheap read per page instead of a re-enrichment of every finding.
// It runs as the re-enrichment pass's last walks, once no finding needs a
// re-score, under the same budget (REENRICH_FINDINGS_PER_MINUTE): each
// round fills at most a round's chunk of findings, and stops starting pages
// once backfillRoundBudget is spent, so a round ends well inside its timeout.
const backfillRoundBudget = 2 * time.Minute

// fieldBackfiller fills a backfilled field for the findings ids, in order,
// and reports how many leading ids it handled (filled, found gone, or found
// drifted) and which drifted: a checked column moved, so they need a
// re-score. An unmeasured finding counts as handled but stays due.
type fieldBackfiller interface {
	BackfillPage(ctx context.Context, f enrichcache.Field, ids []string) (done int, drifted []string, err error)
}

type backfillFindingReader interface {
	ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
}

type backfillEnricher interface {
	Backfill(ctx context.Context, f enrichcache.Field, rows []finding.Finding) (enrich.BackfillResult, error)
}

type backfillRecorder interface {
	MarkBackfilled(ctx context.Context, f enrichcache.Field, keys map[string]enrichcache.Key) error
	InvalidateFingerprints(ctx context.Context, findingIDs []string) error
}

// backfillRunner is the production fieldBackfiller: it reads each page's
// findings fresh, has enrich fill the field, and records the version filled.
type backfillRunner struct {
	findings backfillFindingReader
	enrich   backfillEnricher
	cache    backfillRecorder
	// now is the clock the round budget is measured on; nil is time.Now.
	now func() time.Time
}

func (r *backfillRunner) clock() time.Time {
	if r.now == nil {
		return time.Now()
	}
	return r.now()
}

func (r *backfillRunner) BackfillPage(ctx context.Context, f enrichcache.Field, ids []string) (int, []string, error) {
	stop := r.clock().Add(backfillRoundBudget)
	var drifted []string
	done := 0
	for done < len(ids) {
		if done > 0 && !r.clock().Before(stop) {
			break
		}
		page := ids[done:min(done+enrich.MaxBatchFindings, len(ids))]
		// The stored row is carried forward, so it must be the newest one.
		rows, err := r.findings.ByIDs(dbutil.ReadOwnWrites(ctx), page)
		if err != nil {
			return done, drifted, fmt.Errorf("BackfillPage: %w", err)
		}
		live, gone := liveFindings(page, rows)
		if len(gone) > 0 {
			// A resolved or vanished finding leaves the due set, as its
			// enrichment does (EnrichWorker.forgetFingerprint).
			if err := r.cache.InvalidateFingerprints(ctx, gone); err != nil {
				log.FromContext(ctx).Warn().Err(err).Int("findings", len(gone)).Msg("backfill: clearing gone findings' fingerprints failed")
			}
		}
		res, err := r.enrich.Backfill(ctx, f, live)
		if err != nil {
			return done, drifted, fmt.Errorf("BackfillPage: %w", err)
		}
		keys := make(map[string]enrichcache.Key, len(res.Filled))
		byID := make(map[string]finding.Finding, len(live))
		for _, row := range live {
			byID[row.ID] = row
		}
		for _, id := range res.Filled {
			keys[id] = keyOf(byID[id])
		}
		if err := r.cache.MarkBackfilled(ctx, f, keys); err != nil {
			return done, drifted, fmt.Errorf("BackfillPage: %w", err)
		}
		if len(res.Unmeasured) > 0 {
			log.FromContext(ctx).Warn().Str("field", string(f)).Int("findings", len(res.Unmeasured)).
				Msg("backfill: reads failed; those findings stay due and read unknown")
		}
		drifted = append(drifted, res.Drifted...)
		done += len(page)
	}
	return done, drifted, nil
}

// liveFindings splits a page into the findings to fill and the ids that are
// gone: not found, resolved, or alert-only (never scored, ADR 103).
func liveFindings(page []string, rows []finding.Finding) (live []finding.Finding, gone []string) {
	found := make(map[string]bool, len(rows))
	for _, f := range rows {
		found[f.ID] = true
		if f.Resolved() || f.AlertOnly() {
			gone = append(gone, f.ID)
			continue
		}
		live = append(live, f)
	}
	for _, id := range page {
		if !found[id] {
			gone = append(gone, id)
		}
	}
	return live, gone
}

// keyOf is the scope key enrichcache matches a finding's bumps on.
func keyOf(f finding.Finding) enrichcache.Key {
	return enrichcache.Key{Source: f.Source, CheckID: f.CheckID, Type: f.Type}
}

// nextBackfillField is the backfilled field after cur in registry order (""
// is before the first), false after the last.
func nextBackfillField(cur string) (string, bool) {
	seen := cur == ""
	for _, l := range enrichcache.Fields {
		if l.Backfill == nil {
			continue
		}
		if seen {
			return string(l.Field), true
		}
		seen = string(l.Field) == cur
	}
	return "", false
}

// backfillRound fills one round's chunk of the findings a backfill of
// args.Backfill has still to fill. A drifted finding is admitted for a
// re-score like any other round's; a failed page keeps the cursor before it.
func (w *ReenrichWorker) backfillRound(ctx context.Context, queue reenrichQueue, args ReenrichAllArgs, cutoff time.Time, perMinute int, why string) (*ReenrichAllArgs, error) {
	logger := log.FromContext(ctx)
	if w.cache == nil || w.backfill == nil {
		return nil, nil
	}
	field := enrichcache.Field(args.Backfill)
	ids, err := w.cache.BackfillIDs(ctx, field, args.AfterID, reenrichChunkFor(perMinute))
	if err != nil {
		return nil, fmt.Errorf("ReenrichWorker: %w", err)
	}
	if len(ids) == 0 {
		if next, ok := nextBackfillField(args.Backfill); ok {
			n := nextRound(args, cutoff, false, "")
			n.Backfill = next
			return &n, nil
		}
		return w.converge(ctx, queue, args, cutoff)
	}
	done, drifted, err := w.backfill.BackfillPage(ctx, field, ids)
	if err != nil {
		logger.Warn().Err(err).Str("field", args.Backfill).Int("done", done).
			Msg("reenrich: backfill page failed — the rest retry next round")
	}
	admitted := w.rescoreDrifted(ctx, queue, drifted)
	logger.Info().Int("round", args.Round).Str("phase", "backfill_"+args.Backfill).Int("candidates", len(ids)).
		Int("handled", done).Int("drifted", len(drifted)).Int("rescores_admitted", admitted).
		Int("budget_per_minute", perMinute).Str("budget_reason", why).Msg("reenrich: backfill round")
	if done == 0 {
		next := nextRound(args, cutoff, true, args.AfterID)
		return &next, nil
	}
	next := nextRound(args, cutoff, false, ids[done-1])
	return &next, nil
}

// rescoreDrifted admits the drifted findings for a re-score and returns how
// many landed. Their inputs did not move as the change gate sees them (the
// fingerprint hashes no dependents count, and a backfilled field is not in its
// prefix), so admitted as they are they would be skipped as fresh: their
// fingerprints are cleared first, which is what makes the visit a re-score.
// A clear that fails admits none of them; they stay due for the next walk.
func (w *ReenrichWorker) rescoreDrifted(ctx context.Context, queue reenrichQueue, drifted []string) int {
	if len(drifted) == 0 {
		return 0
	}
	if err := w.cache.InvalidateFingerprints(ctx, drifted); err != nil {
		log.FromContext(ctx).Warn().Err(err).Int("drifted", len(drifted)).
			Msg("reenrich: clearing drifted findings' fingerprints failed — they stay due for the next walk")
		return 0
	}
	// A drifted finding stays due until its re-score stores the field.
	return w.enqueue(ctx, queue, drifted, true)
}

// convergeBackfill runs once no finding needs a re-score: done when no
// backfill is due. Otherwise the next round walks the backfilled fields; a
// pass that has walked them already restarts them, at most
// reenrichMaxRestarts times like the stale walks. A due backfill with no
// backfiller wired ends the pass unrecorded, never complete.
func (w *ReenrichWorker) convergeBackfill(ctx context.Context, args ReenrichAllArgs, cutoff time.Time) (*ReenrichAllArgs, bool, error) {
	logger := log.FromContext(ctx)
	pending, err := w.cache.PendingBackfill(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("ReenrichWorker: %w", err)
	}
	if pending == 0 {
		return nil, true, nil
	}
	first, ok := nextBackfillField("")
	if w.backfill == nil || !ok {
		logger.Error().Int("pending", pending).Msg("reenrich: findings await a backfill this worker cannot run — pass NOT recorded complete")
		return nil, false, nil
	}
	restarts := args.Restarts
	if args.Backfill != "" {
		if restarts >= reenrichMaxRestarts {
			logger.Error().Int("pending", pending).Int("restarts", restarts).
				Msg("reenrich: findings still await a backfill after every walk — corpus NOT fully reprocessed; they read unknown")
			return nil, false, nil
		}
		restarts++
	}
	next := nextRound(args, cutoff, false, "")
	next.Backfill, next.Restarts = first, restarts
	logger.Info().Int("pending", pending).Str("field", first).Msg("reenrich: no finding needs a re-score; backfilling")
	return &next, false, nil
}
