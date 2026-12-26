package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type sourceSweepReader interface {
	SweepRanges(context.Context) ([]finding.SweepRange, error)
	SweepCandidates(context.Context, finding.SweepRange, string, int, finding.Filter) (finding.SweepKeyPage, []string, error)
}

type sourceSweepCursor struct {
	Ranges   []finding.SweepRange `json:"ranges"`
	Source   int                  `json:"source"`
	After    string               `json:"after"`
	Severity int                  `json:"severity"`
	Before   time.Time            `json:"before"`
	Admitted int64                `json:"admitted"`
}

// The ordinary timer is unchanged. A continuation yields after a soft five
// seconds or 512K requested keys, using 8192-row pages and transactional
// progress. Time is checked between pages, not by interrupting a page or its
// commit. Charge the requested limit even if EOF or byte clipping returns fewer
// keys, so wide rows cannot multiply source reads.
// Scoring completion is measured separately; changes behind a key cursor belong
// to the next pass, not to a claim that this pass has scored the current corpus.
func (w *EnrichSweepWorker) workBatchSweep(ctx context.Context, job *river.Job[EnrichSweepArgs], repo *enrichwork.Repo) error {
	reader, ok := w.findings.(sourceSweepReader)
	if !ok {
		return fmt.Errorf("workBatchSweep: source-key reader unavailable")
	}
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return fmt.Errorf("workBatchSweep: client: %w", err)
	}
	if err := repo.Wake(ctx, client); err != nil {
		return err
	}
	forwardStrandedEnrich(ctx, repo, client)
	cold := job != nil && job.Args.BackfillOnly
	mode, priority := "drift", enrichSweepPriority
	if cold {
		mode, priority = "backfill", river.PriorityDefault
	}
	progress, err := repo.Progress(ctx, mode)
	if err != nil {
		return err
	}
	var cursor sourceSweepCursor
	if progress.Cursor == "" {
		if !cold && w.gate.redundant() {
			log.FromContext(ctx).Info().Msg("enrich sweep skipped: graph signals unchanged since the last completed pass")
			return nil
		}
		if !cold && w.recheckChangedResources(ctx) {
			return nil
		}
		if !cold {
			enqueueDeferredBackfill(ctx)
		}
		if !cold && w.alerts != nil {
			if _, err := w.alerts.PruneAlertStates(ctx, time.Now().Add(-alertStateRetention)); err != nil {
				log.FromContext(ctx).Warn().Err(err).Msg("enrich sweep: alert-state prune failed")
			}
		}
		cursor.Ranges, err = reader.SweepRanges(ctx)
		if err != nil {
			return err
		}
		cursor.Before = time.Now().UTC().Truncate(time.Millisecond)
		if len(cursor.Ranges) == 0 {
			return nil
		}
		if !cold {
			w.gate.started(cursor.Before)
		}
		if err := saveSourceSweep(ctx, repo, client, mode, &progress, cursor, nil, priority); err != nil {
			return err
		}
	} else if err := json.Unmarshal([]byte(progress.Cursor), &cursor); err != nil {
		return fmt.Errorf("workBatchSweep: invalid saved cursor: %w", err)
	}
	if cursor.Source < 0 || cursor.Source >= len(cursor.Ranges) || cursor.Severity < 0 || cursor.Severity >= len(backfillSeverities) || cursor.Before.IsZero() {
		return fmt.Errorf("workBatchSweep: invalid enumeration bounds")
	}
	sliceStarted := time.Now()
	for remaining := 512 * 1024; remaining > 0 && time.Since(sliceStarted) < 5*time.Second; {
		if err := ctx.Err(); err != nil {
			return err
		}
		scope := cursor.Ranges[cursor.Source]
		filter := finding.Filter{EnrichedBefore: cursor.Before}
		if cold {
			filter = finding.Filter{Unenriched: true, Severity: backfillSeverities[cursor.Severity]}
		}
		limit := min(8192, remaining)
		var page finding.SweepKeyPage
		var eligible []string
		if !cold && w.checker != nil {
			page, eligible, err = w.checker.Page(ctx, scope, cursor.After, limit, cursor.Before)
			if page.EnrichedAfterCutoff {
				// An enrichment that was in flight when the pass began stamped
				// this finding after the cutoff, possibly from graph signals older
				// than the ones the pass started under. The pass did not check it.
				w.gate.unchecked()
			}
		} else {
			page, eligible, err = reader.SweepCandidates(ctx, scope, cursor.After, limit, filter)
			if !cold {
				// Without a drift checker nothing reports which findings the
				// cutoff left out, so this pass cannot vouch for all of them.
				w.gate.unchecked()
			}
		}
		remaining -= limit
		if err != nil {
			return fmt.Errorf("workBatchSweep: source page: %w", err)
		}
		wanted := make(map[string]bool, len(eligible))
		for _, id := range eligible {
			wanted[id] = true
		}
		if len(eligible) == 0 && len(page.IDs) > 0 {
			next := cursor
			next.After = page.AfterID
			if err := saveSourceSweep(ctx, repo, client, mode, &progress, next, nil, priority); err != nil {
				return err
			}
			cursor = next
		}
		if len(eligible) > 0 {
			err := admitEnrichmentKeys(ctx, len(page.IDs), func(i int) (enrichwork.Input, bool) {
				id := page.IDs[i]
				return enrichwork.Input{ID: id, Source: scope.Source}, wanted[id]
			}, func(end int, inputs []enrichwork.Input) error {
				next := cursor
				next.After = page.IDs[end-1]
				next.Admitted += int64(len(inputs))
				if err := saveSourceSweep(ctx, repo, client, mode, &progress, next, inputs, priority); err != nil {
					return err
				}
				cursor = next
				return nil
			})
			if err != nil {
				if errors.Is(err, enrichwork.ErrFull) {
					return river.JobSnooze(enrichBackfillDelay)
				}
				return err
			}
		}
		if !page.Done {
			continue
		}
		cursor.Source++
		cursor.After = ""
		if cursor.Source == len(cursor.Ranges) {
			cursor.Source = 0
			if cold {
				cursor.Severity++
			}
			if !cold || cursor.Severity == len(backfillSeverities) {
				if err := repo.EnqueuePage(ctx, client, mode, progress, "", nil, priority); err != nil {
					return err
				}
				// Cold completion with admitted work needs a verification pass:
				// late/new IDs and pending scores are not silently declared done.
				if cold && cursor.Admitted > 0 {
					return river.JobSnooze(enrichBackfillDelay)
				}
				if !cold {
					w.gate.finished(cursor.Before)
				}
				return nil
			}
		}
		if err := saveSourceSweep(ctx, repo, client, mode, &progress, cursor, nil, priority); err != nil {
			return err
		}
	}
	return river.JobSnooze(100 * time.Millisecond)
}

// strandedEnrichAfter is how long a per-finding enrich job may sit available
// before the sweep forwards it. A job River does fetch is forwarded by
// EnrichWorker within seconds, so only one queued below the batch wakeups'
// priority, which River never fetches, waits this long.
const strandedEnrichAfter = 10 * time.Minute

// forwardStrandedEnrich admits stranded per-finding enrich jobs to the pending
// table, each at its own priority, and deletes them in the same transaction.
// Before re-enrichment admitted through the pending table, its rounds queued
// such jobs below every batch wakeup, and the sweep is what recovers them.
// A failure leaves them queued for the next sweep, so it is logged, not fatal.
func forwardStrandedEnrich(ctx context.Context, repo *enrichwork.Repo, client *river.Client[pgx.Tx]) {
	got, err := repo.ForwardStranded(ctx, client, EnrichArgs{}.Kind(), strandedEnrichAfter, enrichArgsFindingID)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Int("forwarded", got.Forwarded).Int("left", got.Left).Int("cancelled", got.Cancelled).
			Msg("enrich sweep: forwarding stranded enrich jobs failed; the next sweep retries the rest")
		return
	}
	if got.Forwarded > 0 || got.Left > 0 || got.Cancelled > 0 {
		// Left counts the jobs whose shard was full: they stay queued on River
		// until the shard's pending rows drain below the admission limit.
		// Cancelled counts jobs naming no finding, each logged once with its id.
		log.FromContext(ctx).Info().Int("forwarded", got.Forwarded).Int("left", got.Left).Int("cancelled", got.Cancelled).
			Msg("enrich sweep: forwarded stranded enrich jobs to pending enrichment")
	}
}

func enrichArgsFindingID(encoded []byte) (string, error) {
	var args EnrichArgs
	if err := json.Unmarshal(encoded, &args); err != nil {
		return "", fmt.Errorf("enrichArgsFindingID: %w", err)
	}
	return args.FindingID, nil
}

func saveSourceSweep(ctx context.Context, repo *enrichwork.Repo, client *river.Client[pgx.Tx], mode string, progress *enrichwork.Progress, cursor sourceSweepCursor, inputs []enrichwork.Input, priority int) error {
	data, err := json.Marshal(cursor)
	if err != nil {
		return fmt.Errorf("saveSourceSweep: encode: %w", err)
	}
	if err := repo.EnqueuePage(ctx, client, mode, *progress, string(data), inputs, priority); err != nil {
		return err
	}
	progress.Cursor = string(data)
	progress.Revision++
	return nil
}
