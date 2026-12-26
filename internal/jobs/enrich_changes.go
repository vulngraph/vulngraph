package jobs

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// A sync that changes stored findings records their identifiers as one batch
// in ClickHouse and enqueues one EnrichChangesArgs for it. The job pages the
// batch into the bounded pending table, where the per-shard batch workers
// score it in parallel. Pending capacity therefore limits how much is admitted
// at once, never how much one sync may change: what does not fit stays in the
// batch, and the job's own arguments are the cursor.
//
// The batch write is ClickHouse and the enqueue is Postgres, so either can be
// lost to a crash. The periodic drift sweep is the recovery: a changed
// finding's fingerprint no longer matches its cache entry, whether or not this
// job ever ran.

// enrichChangesSlicePages bounds one execution, like the batch worker's 16
// units: the job yields its slot and continues from a successor.
const enrichChangesSlicePages = 16

// enrichChangesFullDelay is how long a job waits when the pending table
// refused it. Draining a full table takes the batch workers a few seconds.
const enrichChangesFullDelay = 5 * time.Second

// observedChangesOfferBudget bounds one offer of observed changes: a ClickHouse
// insert of identifiers and a Postgres insert.
const observedChangesOfferBudget = 30 * time.Second

// enrichChangesMaxAttempts covers a transient ClickHouse or Postgres error.
// Waiting for capacity is a snooze and spends none; past this the drift sweep
// owns the remainder.
const enrichChangesMaxAttempts = 3

// EnrichChangesArgs names one batch of changed findings and the last
// identifier already admitted from it. It never carries the identifiers.
type EnrichChangesArgs struct {
	Batch string `json:"batch"`
	After string `json:"after,omitempty"`
	// ChangedAt is the change origin of the sync that recorded the batch
	// (changeOriginFrom), 0 when none; RunID, Origin and ConnectorID are that
	// sync's run, the origin's kind and its connector. Admitted findings carry
	// all four.
	ChangedAt   int64  `json:"changed_at,omitempty"`
	RunID       int64  `json:"sync_run_id,omitempty"`
	Origin      string `json:"origin,omitempty"`
	ConnectorID string `json:"connector_id,omitempty"`
}

func (EnrichChangesArgs) Kind() string { return "enrich_changes" }

func (EnrichChangesArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: queueEnrich, MaxAttempts: enrichChangesMaxAttempts,
		UniqueOpts: river.UniqueOpts{ByArgs: true, ByState: uniqueStates}}
}

type changedFindingReader interface {
	ChangedFindingsPage(ctx context.Context, batch, after string, limit int) ([]finding.ObservedRef, error)
}

type findingChangeRecorder interface {
	RecordFindingChanges(ctx context.Context, batch string, refs []finding.ObservedRef) error
}

// changeQueue is the durable admission a producer and the changes worker
// share. pendingChangeQueue is the production implementation.
type changeQueue interface {
	// Admit publishes pending work, or returns enrichwork.ErrFull unchanged.
	Admit(ctx context.Context, inputs []enrichwork.Input) error
	// Start enqueues the job that pages a recorded batch from its beginning.
	Start(ctx context.Context, batch string) error
	// Continue completes job and schedules its successor atomically.
	Continue(ctx context.Context, job *river.Job[EnrichChangesArgs], next EnrichChangesArgs, delay time.Duration) error
	// Backfill wakes the never-enriched backfill for refused new findings.
	Backfill(ctx context.Context)
}

type pendingChangeQueue struct {
	repo   *enrichwork.Repo
	client *river.Client[pgx.Tx]
}

func (q pendingChangeQueue) Admit(ctx context.Context, inputs []enrichwork.Input) error {
	return q.repo.Enqueue(ctx, q.client, inputs, river.PriorityDefault)
}

func (q pendingChangeQueue) Start(ctx context.Context, batch string) error {
	o := changeOriginFrom(ctx)
	if _, err := q.client.Insert(ctx, EnrichChangesArgs{Batch: batch, ChangedAt: o.OriginMs, RunID: o.ID, Origin: o.Origin, ConnectorID: o.ConnectorID}, nil); err != nil {
		return fmt.Errorf("Start: %w", err)
	}
	return nil
}

func (q pendingChangeQueue) Continue(ctx context.Context, job *river.Job[EnrichChangesArgs], next EnrichChangesArgs, delay time.Duration) error {
	var opts *river.InsertOpts
	if delay > 0 {
		opts = &river.InsertOpts{ScheduledAt: time.Now().Add(delay)}
	}
	return enrichwork.Handoff(ctx, q.repo, q.client, job, next, opts)
}

func (pendingChangeQueue) Backfill(ctx context.Context) { enqueueDeferredBackfill(ctx) }

// changeQueueFromContext returns nil when the worker runs without durable
// pending work (legacy per-finding jobs, unit tests driving a worker directly).
func changeQueueFromContext(ctx context.Context) changeQueue {
	repo := enrichwork.FromContext(ctx)
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if repo == nil || err != nil {
		return nil
	}
	return pendingChangeQueue{repo: repo, client: client}
}

// watchResolvedPeers offers siblings of a finding that stopped contributing
// evidence. Resolve supplies its committed, hydrated rows, including severity
// and actual resource membership even when the caller supplied only IDs.
func watchResolvedPeers(s *finding.Service) {
	s.WithResolvedRows(func(ctx context.Context, rows []finding.Finding) {
		enqueueObservedChanges(ctx, s, resolvedPeerChanges(rows))
	})
}

func resolvedPeerChanges(rows []finding.Finding) finding.ObservedChanges {
	var resources map[string]bool
	for _, f := range rows {
		if old, _ := enrich.ChangedPeerResources(f, finding.Finding{}); old != "" {
			if resources == nil {
				resources = make(map[string]bool)
			}
			resources[old] = true
		}
	}
	return finding.ObservedChanges{PeerResources: resources}
}

// enqueueObservedChanges offers what one observation created or changed for
// enrichment. Findings re-observed unchanged are not in changes and are not
// offered: their stored score already reflects those inputs, and the drift
// sweep and freshness backstop own everything outside the finding row.
//
// The offer runs detached from the caller's cancellation, on its own short
// budget. It is made for findings that are already stored, often right after
// the sync that stored them was cancelled (timeout, shutdown, memory pressure).
// The retry reads those findings as unchanged and offers nothing for them, so
// an offer that died with the sync would leave them unscored until a drift
// check.
func enqueueObservedChanges(ctx context.Context, recorder findingChangeRecorder, changes finding.ObservedChanges) {
	if len(changes.New) == 0 && len(changes.Changed) == 0 && len(changes.PeerResources) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), observedChangesOfferBudget)
	defer cancel()
	queue := changeQueueFromContext(ctx)
	if queue == nil {
		refs := append(append([]finding.ObservedRef{}, changes.New...), changes.Changed...)
		found := make([]finding.Finding, len(refs))
		for i, ref := range refs {
			found[i] = finding.Finding{ID: ref.ID, Source: ref.Source}
		}
		enqueueEnrichIfCapacity(ctx, found)
		return
	}
	offerObservedChanges(ctx, queue, recorder, changes, uuid.NewString())
}

// offerObservedChanges admits new findings directly and records changed ones
// as a batch for EnrichChangesWorker. The two differ in what finds them when
// admission is refused: a new finding has no enrichment, so the never-enriched
// backfill enumerates it; a changed one still carries its old score, so
// nothing short of a drift check would — it must be kept.
func offerObservedChanges(ctx context.Context, queue changeQueue, recorder findingChangeRecorder, changes finding.ObservedChanges, batch string) {
	origin := changeOriginFrom(ctx)
	admitUnenriched(ctx, queue, len(changes.New), func(i int) enrichwork.Input {
		return origin.stamp(enrichwork.Input{ID: changes.New[i].ID, Source: changes.New[i].Source})
	})
	if len(changes.Changed) > 0 {
		if err := recorder.RecordFindingChanges(ctx, batch, changes.Changed); err != nil {
			log.FromContext(ctx).Error().Err(err).Int("findings", len(changes.Changed)).
				Msg("recording changed findings failed; the drift sweep will re-find them")
		} else if err := queue.Start(ctx, batch); err != nil {
			log.FromContext(ctx).Error().Err(err).Int("findings", len(changes.Changed)).
				Msg("enqueueing changed findings failed; the drift sweep will re-find them")
		}
	}
	if peers, ok := recorder.(interface {
		RecordPeerChanges(context.Context, string, []string) error
	}); ok && len(changes.PeerResources) != 0 {
		peerBatch := uuid.NewString()
		if err := peers.RecordPeerChanges(ctx, peerBatch, slices.Sorted(maps.Keys(changes.PeerResources))); err != nil {
			log.FromContext(ctx).Warn().Err(err).Msg("recording peer changes failed; the drift sweep will recheck them")
		} else if err := queue.Start(ctx, peerBatch); err != nil {
			log.FromContext(ctx).Warn().Err(err).Msg("enqueueing peer changes failed; the drift sweep will recheck them")
		}
	}
}

// admitUnenriched admits findings that have no enrichment yet. What the
// pending table refuses is not kept here: the never-enriched backfill
// enumerates exactly those findings, so it is woken instead.
func admitUnenriched(ctx context.Context, queue changeQueue, count int, inputAt func(int) enrichwork.Input) {
	err := admitEnrichmentKeys(ctx, count, func(i int) (enrichwork.Input, bool) {
		return inputAt(i), true
	}, func(_ int, inputs []enrichwork.Input) error { return queue.Admit(ctx, inputs) })
	if err != nil {
		queue.Backfill(ctx)
	}
}

// EnrichChangesWorker admits one batch of changed findings into pending work.
// It scores nothing: the per-shard batch workers do, in parallel.
type EnrichChangesWorker struct {
	river.WorkerDefaults[EnrichChangesArgs]
	changes changedFindingReader
}

// Timeout overrides River's 1-minute default: a slice is 16 ClickHouse pages
// and their admissions, which can queue behind heavier readers.
func (EnrichChangesWorker) Timeout(*river.Job[EnrichChangesArgs]) time.Duration {
	return 5 * time.Minute
}

func (w *EnrichChangesWorker) Work(ctx context.Context, job *river.Job[EnrichChangesArgs]) error {
	queue := changeQueueFromContext(ctx)
	if queue == nil {
		return fmt.Errorf("Work: durable enrichment admission unavailable")
	}
	return w.admitSlice(ctx, job, queue)
}

func (w *EnrichChangesWorker) admitSlice(ctx context.Context, job *river.Job[EnrichChangesArgs], queue changeQueue) error {
	next, done, err := admitChangedFindings(ctx, w.changes, job.Args, queue)
	full := errors.Is(err, enrichwork.ErrFull)
	if err != nil && !full {
		return fmt.Errorf("Work: %w", err)
	}
	if done {
		return nil
	}
	if next == job.Args.After {
		// Nothing was admitted, so these arguments still name the whole
		// remainder. A snooze keeps them and spends no attempt.
		return river.JobSnooze(enrichChangesFullDelay)
	}
	var delay time.Duration
	if full {
		delay = enrichChangesFullDelay
	}
	if err := queue.Continue(ctx, job, EnrichChangesArgs{Batch: job.Args.Batch, After: next, ChangedAt: job.Args.ChangedAt, RunID: job.Args.RunID, Origin: job.Args.Origin, ConnectorID: job.Args.ConnectorID}, delay); err != nil {
		return fmt.Errorf("Work: %w", err)
	}
	return nil
}

// admitChangedFindings admits up to one slice of a batch after args.After and
// returns the last identifier it durably admitted. The cursor moves only past
// a committed admission, so a refused or failed page is read again.
func admitChangedFindings(ctx context.Context, reader changedFindingReader, args EnrichChangesArgs, queue changeQueue) (string, bool, error) {
	next := args.After
	for range enrichChangesSlicePages {
		page, err := reader.ChangedFindingsPage(ctx, args.Batch, next, enrichwork.MaxRequestRows)
		if err != nil {
			return next, false, fmt.Errorf("admitChangedFindings: %w", err)
		}
		err = admitEnrichmentKeys(ctx, len(page), func(i int) (enrichwork.Input, bool) {
			return argsChange(args).stamp(enrichwork.Input{ID: page[i].ID, Source: page[i].Source}), true
		}, func(end int, inputs []enrichwork.Input) error {
			if err := queue.Admit(ctx, inputs); err != nil {
				return err
			}
			next = page[end-1].ID
			return nil
		})
		if err != nil {
			return next, false, fmt.Errorf("admitChangedFindings: %w", err)
		}
		if len(page) < enrichwork.MaxRequestRows {
			return next, true, nil
		}
	}
	return next, false, nil
}
