package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

// pendingCapacity is the pending table's whole capacity: 64 shards of 512.
const pendingCapacity = enrichwork.Shards * 512

// changeFindingRepo is the storage finding.Service needs for an observation
// and its change batch. Every other Repo method is unimplemented on purpose.
type changeFindingRepo struct {
	finding.Repo
	rows      map[string]finding.Finding
	batches   map[string][]finding.ObservedRef
	pages     []int
	recordErr error
}

func newChangeFindingRepo() *changeFindingRepo {
	return &changeFindingRepo{rows: map[string]finding.Finding{}, batches: map[string][]finding.ObservedRef{}}
}

func (r *changeFindingRepo) Upsert(_ context.Context, rows []finding.Finding) error {
	for _, row := range rows {
		row.Score = r.rows[row.ID].Score // enrichment output lives beside the row
		r.rows[row.ID] = row
	}
	return nil
}

func (r *changeFindingRepo) ByIDs(_ context.Context, ids []string) ([]finding.Finding, error) {
	var out []finding.Finding
	for _, id := range ids {
		if row, ok := r.rows[id]; ok {
			out = append(out, row)
		}
	}
	return out, nil
}

func (r *changeFindingRepo) BySourceIDs(ctx context.Context, _ string, ids []string) ([]finding.Finding, error) {
	return r.ByIDs(ctx, ids)
}

func (r *changeFindingRepo) ResolutionStates(ctx context.Context, ids []string) (map[string]bool, error) {
	return resolutionStatesOf(r.ByIDs(ctx, ids))
}

func (r *changeFindingRepo) RecordChanges(_ context.Context, batch string, refs []finding.ObservedRef) error {
	if r.recordErr != nil {
		return r.recordErr
	}
	r.batches[batch] = append(r.batches[batch], refs...)
	sort.Slice(r.batches[batch], func(i, j int) bool { return r.batches[batch][i].ID < r.batches[batch][j].ID })
	return nil
}

func (r *changeFindingRepo) ChangesPage(_ context.Context, batch, after string, limit int) ([]finding.ObservedRef, error) {
	var page []finding.ObservedRef
	for _, ref := range r.batches[batch] {
		if ref.ID > after && len(page) < limit && (len(page) == 0 || page[len(page)-1].ID != ref.ID) {
			page = append(page, ref)
		}
	}
	r.pages = append(r.pages, len(page))
	return page, nil
}

// memoryChangeQueue is the bounded pending table and the River handoff, in
// memory: Admit refuses a request that does not fit, as a full shard does.
type memoryChangeQueue struct {
	capacity   int
	pending    map[string]string
	requests   []int
	started    []string
	successors []EnrichChangesArgs
	delays     []time.Duration
	backfills  int
	startErr   error
}

func newMemoryChangeQueue(capacity int) *memoryChangeQueue {
	return &memoryChangeQueue{capacity: capacity, pending: map[string]string{}}
}

func (q *memoryChangeQueue) Admit(_ context.Context, inputs []enrichwork.Input) error {
	q.requests = append(q.requests, len(inputs))
	added := 0
	for _, input := range inputs {
		if _, ok := q.pending[input.ID]; !ok {
			added++
		}
	}
	if len(q.pending)+added > q.capacity {
		return fmt.Errorf("shard: %w", enrichwork.ErrFull)
	}
	for _, input := range inputs {
		q.pending[input.ID] = input.Source
	}
	return nil
}

func (q *memoryChangeQueue) Start(_ context.Context, batch string) error {
	if q.startErr != nil {
		return q.startErr
	}
	q.started = append(q.started, batch)
	return nil
}

func (q *memoryChangeQueue) Continue(_ context.Context, _ *river.Job[EnrichChangesArgs], next EnrichChangesArgs, delay time.Duration) error {
	q.successors = append(q.successors, next)
	q.delays = append(q.delays, delay)
	return nil
}

func (q *memoryChangeQueue) Backfill(context.Context) { q.backfills++ }

// score runs the batch processor over up to budget pending findings, one
// scoring unit at a time, and acknowledges them — what the per-shard batch
// workers do, at a rate slower than admission.
func (q *memoryChangeQueue) score(t *testing.T, processor *batchEnrichmentProcessor, budget int) {
	t.Helper()
	inputs := make([]enrichwork.Input, 0, enrichwork.PageRows)
	flush := func() {
		require.NoError(t, processor.processAll(t, t.Context(), inputs))
		for _, input := range inputs {
			delete(q.pending, input.ID)
		}
		budget -= len(inputs)
		inputs = inputs[:0]
	}
	for id, source := range q.pending {
		if budget < enrichwork.PageRows {
			break
		}
		inputs = append(inputs, enrichwork.Input{ID: id, Source: source})
		if len(inputs) == enrichwork.PageRows {
			flush()
		}
	}
	if len(inputs) > 0 {
		flush()
	}
}

// changeScoringRound is how much the stand-in batch workers score between two
// executions of the changes job: one of the sixteen pages a slice admits, so
// admission outruns scoring and pending fills.
const changeScoringRound = enrichwork.MaxRequestRows

// runChangeBatch executes one batch's job chain to completion the way River
// would: a snooze re-runs the same arguments, a handoff runs the successor.
// The batch workers drain pending between executions. waits counts the
// executions that pending capacity cut short.
func runChangeBatch(t *testing.T, worker *EnrichChangesWorker, queue *memoryChangeQueue, processor *batchEnrichmentProcessor, batch string) (executions, waits int) {
	t.Helper()
	args := EnrichChangesArgs{Batch: batch}
	for executions < 10_000 {
		executions++
		encoded, err := json.Marshal(args)
		require.NoError(t, err)
		require.Less(t, len(encoded), 256, "job arguments are a cursor, never the identifiers")
		handed := len(queue.successors)
		err = worker.admitSlice(t.Context(), &river.Job[EnrichChangesArgs]{Args: args}, queue)
		require.LessOrEqual(t, len(queue.pending), queue.capacity)
		var snooze *river.JobSnoozeError
		switch {
		case errors.As(err, &snooze):
			require.Len(t, queue.successors, handed, "a refused slice keeps its own arguments")
			waits++
		case err != nil:
			require.NoError(t, err)
		case len(queue.successors) == handed:
			for len(queue.pending) > 0 {
				queue.score(t, processor, pendingCapacity)
			}
			return executions, waits
		default:
			require.Greater(t, queue.successors[handed].After, args.After, "the cursor only moves forward")
			args = queue.successors[handed]
			if queue.delays[handed] > 0 {
				waits++
			}
		}
		queue.score(t, processor, changeScoringRound)
	}
	t.Fatal("change batch did not finish")
	return executions, waits
}

func changeFixture(n int, severity finding.Severity) []finding.Finding {
	found := make([]finding.Finding, n)
	for i := range found {
		found[i] = finding.Finding{ID: fmt.Sprintf("finding-%06d", i), Source: "provider", Type: "misconfiguration",
			Severity: severity, ResourceID: fmt.Sprintf("asset-%06d", i), CheckID: "check", DetectedAt: gateNow}
	}
	return found
}

// The measured failure: a wave re-sent every finding, changed a few, and the
// changed ones waited for a serial key sweep. Here more findings change than
// the pending table can hold, unchanged findings are re-observed around them,
// and every changed finding is scored by the batch processor with no sweep
// reader in the test at all.
func TestChangedFindingsBeyondPendingCapacityAreScoredWithoutASweep(t *testing.T) {
	const total, changed = 60_000, 40_000
	require.Greater(t, changed, pendingCapacity)
	repo := newChangeFindingRepo()
	svc := finding.NewService(repo)
	cache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
	scorer := &batchWorkScorer{}
	enricher := &EnrichWorker{findings: &batchWorkReader{}, enrich: scorer, cache: cache, now: func() time.Time { return gateNow }}
	processor := &batchEnrichmentProcessor{worker: enricher, findings: repo}
	worker := &EnrichChangesWorker{changes: svc}
	queue := newMemoryChangeQueue(pendingCapacity)
	unchangedAssets := map[string]bool{}

	// Initial load. Every finding is new; what does not fit is left to the
	// never-enriched backfill, exactly as before. Stand in for that backfill by
	// marking every stored finding enriched.
	first, err := svc.RecordObservedChanges(t.Context(), changeFixture(total, finding.SeverityHigh), observationDiff(unchangedAssets))
	require.NoError(t, err)
	require.Len(t, first.New, total)
	require.Empty(t, first.Changed)
	offerObservedChanges(t.Context(), queue, svc, first, "initial")
	require.Positive(t, queue.backfills, "refused new findings wake the backfill")
	require.Empty(t, queue.started, "new findings need no change batch")
	queue.pending = map[string]string{}
	for id, row := range repo.rows {
		row.Score = 30
		repo.rows[id] = row
		cache.entries[id] = cachedFP(row, time.Minute)
	}
	queue.requests, queue.backfills = nil, 0

	// An unchanged wave: every finding re-observed, nothing offered.
	same, err := svc.RecordObservedChanges(t.Context(), changeFixture(total, finding.SeverityHigh), observationDiff(unchangedAssets))
	require.NoError(t, err)
	offerObservedChanges(t.Context(), queue, svc, same, "unchanged")
	require.Empty(t, same.New)
	require.Empty(t, same.Changed)
	require.Empty(t, queue.requests, "an unchanged re-observation admits nothing")
	require.Empty(t, queue.started)
	require.Empty(t, repo.batches)
	require.Zero(t, queue.backfills)

	// The changed wave: more findings change than pending can hold.
	wave := changeFixture(total, finding.SeverityHigh)
	for i := range changed {
		wave[i].Severity = finding.SeverityCritical
	}
	moved, err := svc.RecordObservedChanges(t.Context(), wave, observationDiff(unchangedAssets))
	require.NoError(t, err)
	require.Empty(t, moved.New)
	require.Len(t, moved.Changed, changed)
	offerObservedChanges(t.Context(), queue, svc, moved, "wave")
	require.Equal(t, []string{"wave"}, queue.started, "one job for the whole burst")
	require.Empty(t, queue.pending, "the producer admits nothing itself, so it cannot be refused")

	executions, waits := runChangeBatch(t, worker, queue, processor, "wave")
	require.Positive(t, waits, "pending filled, and the batch waited instead of dropping the remainder")
	require.Greater(t, executions, changed/(enrichChangesSlicePages*enrichwork.MaxRequestRows))
	sort.Strings(scorer.ids)
	want := make([]string, changed)
	for i := range want {
		want[i] = wave[i].ID
	}
	require.Equal(t, want, scorer.ids, "every changed finding scored once; no unchanged finding scored")
	require.Zero(t, queue.backfills)
	for _, n := range queue.requests {
		require.LessOrEqual(t, n, enrichwork.MaxRequestRows)
	}
	for _, n := range repo.pages {
		require.LessOrEqual(t, n, enrichwork.MaxRequestRows)
	}
	for _, delay := range queue.delays {
		require.Contains(t, []time.Duration{0, enrichChangesFullDelay}, delay)
	}
}

// River runs a job at least once. Replaying a whole batch — a retried slice,
// a duplicate batch job — admits the same identifiers again and scores none
// of them twice: the batch worker's change-gate finds them fresh.
func TestReplayedChangeBatchScoresNothingTwice(t *testing.T) {
	const changed = 3000
	repo := newChangeFindingRepo()
	svc := finding.NewService(repo)
	cache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
	scorer := &batchWorkScorer{}
	enricher := &EnrichWorker{findings: &batchWorkReader{}, enrich: scorer, cache: cache, now: func() time.Time { return gateNow }}
	processor := &batchEnrichmentProcessor{worker: enricher, findings: repo}
	worker := &EnrichChangesWorker{changes: svc}
	queue := newMemoryChangeQueue(pendingCapacity)
	_, err := svc.RecordObservedChanges(t.Context(), changeFixture(changed, finding.SeverityHigh), observationDiff(map[string]bool{}))
	require.NoError(t, err)
	for id, row := range repo.rows {
		row.Score = 30
		repo.rows[id] = row
		cache.entries[id] = cachedFP(row, time.Minute)
	}
	moved, err := svc.RecordObservedChanges(t.Context(), changeFixture(changed, finding.SeverityCritical), observationDiff(map[string]bool{}))
	require.NoError(t, err)
	offerObservedChanges(t.Context(), queue, svc, moved, "wave")
	offerObservedChanges(t.Context(), queue, svc, moved, "wave") // the same batch recorded and started twice
	runChangeBatch(t, worker, queue, processor, "wave")
	require.Len(t, scorer.ids, changed)
	runChangeBatch(t, worker, queue, processor, "wave")
	require.Len(t, scorer.ids, changed, "a replay re-admits and re-reads, but scores nothing again")
}

// A refused admission leaves the cursor where the last committed page put it,
// and a failed read or admission is an error, not a completed batch.
func TestChangeBatchAdmissionKeepsCommittedCursor(t *testing.T) {
	repo := newChangeFindingRepo()
	refs := make([]finding.ObservedRef, 3000)
	for i := range refs {
		refs[i] = finding.ObservedRef{ID: fmt.Sprintf("finding-%06d", i), Source: "provider"}
	}
	require.NoError(t, repo.RecordChanges(t.Context(), "wave", refs))
	svc := finding.NewService(repo)
	worker := &EnrichChangesWorker{changes: svc}

	t.Run("no room: snoozed with the same arguments", func(t *testing.T) {
		queue := newMemoryChangeQueue(100)
		err := worker.admitSlice(t.Context(), &river.Job[EnrichChangesArgs]{Args: EnrichChangesArgs{Batch: "wave"}}, queue)
		var snooze *river.JobSnoozeError
		require.ErrorAs(t, err, &snooze)
		require.Equal(t, enrichChangesFullDelay, snooze.Duration)
		require.Empty(t, queue.successors)
		require.Empty(t, queue.pending)
	})
	t.Run("partial room: the successor starts after the admitted prefix", func(t *testing.T) {
		queue := newMemoryChangeQueue(1024 + 512)
		require.NoError(t, worker.admitSlice(t.Context(), &river.Job[EnrichChangesArgs]{Args: EnrichChangesArgs{Batch: "wave"}}, queue))
		require.Equal(t, []EnrichChangesArgs{{Batch: "wave", After: refs[1535].ID}}, queue.successors)
		require.Equal(t, []time.Duration{enrichChangesFullDelay}, queue.delays)
		require.Len(t, queue.pending, 1536)
	})
	t.Run("room for all: completes without a successor", func(t *testing.T) {
		queue := newMemoryChangeQueue(pendingCapacity)
		require.NoError(t, worker.admitSlice(t.Context(), &river.Job[EnrichChangesArgs]{Args: EnrichChangesArgs{Batch: "wave", After: refs[999].ID}}, queue))
		require.Empty(t, queue.successors)
		require.Len(t, queue.pending, 2000)
	})
	t.Run("a long batch yields after one slice", func(t *testing.T) {
		long := newChangeFindingRepo()
		many := make([]finding.ObservedRef, enrichChangesSlicePages*enrichwork.MaxRequestRows+1)
		for i := range many {
			many[i] = finding.ObservedRef{ID: fmt.Sprintf("finding-%06d", i), Source: "provider"}
		}
		require.NoError(t, long.RecordChanges(t.Context(), "long", many))
		queue := newMemoryChangeQueue(len(many))
		require.NoError(t, (&EnrichChangesWorker{changes: finding.NewService(long)}).admitSlice(t.Context(),
			&river.Job[EnrichChangesArgs]{Args: EnrichChangesArgs{Batch: "long"}}, queue))
		require.Equal(t, []EnrichChangesArgs{{Batch: "long", After: many[len(many)-2].ID}}, queue.successors)
		require.Equal(t, []time.Duration{0}, queue.delays, "a slice boundary is not a wait")
	})
	t.Run("an unreadable batch fails the job and admits nothing", func(t *testing.T) {
		queue := newMemoryChangeQueue(pendingCapacity)
		err := (&EnrichChangesWorker{changes: finding.NewService(finding.Repo(nil))}).admitSlice(t.Context(),
			&river.Job[EnrichChangesArgs]{Args: EnrichChangesArgs{Batch: "wave"}}, queue)
		require.ErrorContains(t, err, "unavailable")
		var snooze *river.JobSnoozeError
		require.NotErrorAs(t, err, &snooze)
		require.Empty(t, queue.pending)
		require.Empty(t, queue.successors)
	})
	t.Run("without durable admission the job fails rather than completes", func(t *testing.T) {
		require.ErrorContains(t, worker.Work(t.Context(), &river.Job[EnrichChangesArgs]{Args: EnrichChangesArgs{Batch: "wave"}}), "unavailable")
	})
}

// A crash between the ClickHouse write and the enqueue, or a failed batch
// write, loses the direct path. The drift sweep's own check still finds the
// changed finding, because its stored inputs no longer match its cache entry.
func TestLostChangeBatchIsRefoundByTheDriftCheck(t *testing.T) {
	for _, tc := range []struct {
		name string
		lose func(*changeFindingRepo, *memoryChangeQueue)
	}{
		{"batch write failed", func(r *changeFindingRepo, _ *memoryChangeQueue) { r.recordErr = errors.New("clickhouse unavailable") }},
		{"enqueue failed", func(_ *changeFindingRepo, q *memoryChangeQueue) { q.startErr = errors.New("postgres unavailable") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newChangeFindingRepo()
			svc := finding.NewService(repo)
			cache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
			queue := newMemoryChangeQueue(pendingCapacity)
			_, err := svc.RecordObservedChanges(t.Context(), changeFixture(4, finding.SeverityHigh), observationDiff(map[string]bool{}))
			require.NoError(t, err)
			for id, row := range repo.rows {
				row.Score = 30
				repo.rows[id] = row
				cache.entries[id] = cachedFP(row, time.Minute)
			}
			wave := changeFixture(4, finding.SeverityHigh)
			wave[2].Severity = finding.SeverityCritical
			moved, err := svc.RecordObservedChanges(t.Context(), wave, observationDiff(map[string]bool{}))
			require.NoError(t, err)
			require.Equal(t, []finding.ObservedRef{{ID: wave[2].ID, Source: "provider"}}, moved.Changed)
			tc.lose(repo, queue)
			offerObservedChanges(t.Context(), queue, svc, moved, "lost")
			require.Empty(t, queue.started)
			require.Empty(t, queue.pending)

			ids := make([]string, len(wave))
			for i, f := range wave {
				ids[i] = f.ID
			}
			enricher := &EnrichWorker{cache: cache, now: func() time.Time { return gateNow }}
			needed, err := checkTestIDs(&enrichmentSweepChecker{worker: enricher, findings: &sweepCheckReader{rows: repo.rows}}, t.Context(), "provider", ids)
			require.NoError(t, err)
			require.Equal(t, []string{wave[2].ID}, needed)
		})
	}
}

// What counts as a change is the static enrichment fingerprint, plus the
// asset: a finding on a changed asset is offered even when its row is the same.
func TestObservationDiffFollowsTheFingerprintAndTheAsset(t *testing.T) {
	base := finding.Finding{ID: "id", Source: "base_image", Type: "vulnerability", CheckID: "cve", ResourceID: "asset",
		Severity: finding.SeverityHigh, Metadata: map[string]string{finding.SecretValidityKey: "active", "running_images": "3"}}
	edits := map[string]func(*finding.Finding){
		"source":   func(f *finding.Finding) { f.Source = "other" },
		"severity": func(f *finding.Finding) { f.Severity = finding.SeverityCritical },
		"type":     func(f *finding.Finding) { f.Type = "other" },
		"resource": func(f *finding.Finding) { f.ResourceID = "other" },
		"check":    func(f *finding.Finding) { f.CheckID = "other" },
		"secret": func(f *finding.Finding) {
			f.Metadata = map[string]string{finding.SecretValidityKey: "inactive", "running_images": "3"}
		},
		"root cause": func(f *finding.Finding) {
			f.Metadata = map[string]string{finding.SecretValidityKey: "active", "running_images": "4"}
		},
	}
	none := observationDiff(map[string]bool{})
	for name, edit := range edits {
		observed := base
		edit(&observed)
		require.NotEqual(t, fingerprintInput(base), fingerprintInput(observed), name)
		require.False(t, none.Unchanged(base, observed), "%s is a fingerprint input, so it is a change", name)
	}
	cosmetic := base
	cosmetic.Title, cosmetic.DetectedAt, cosmetic.KnownExploited = "reworded", gateNow, true
	cosmetic.Metadata = map[string]string{finding.SecretValidityKey: "active", "running_images": "3", "unrelated": "x"}
	require.True(t, none.Unchanged(base, cosmetic), "fields the fingerprint ignores are not a change")
	require.False(t, observationDiff(map[string]bool{"asset": true}).Unchanged(base, base), "the finding's asset changed")
	require.True(t, observationDiff(map[string]bool{"elsewhere": true}).Unchanged(base, base))
	require.False(t, observationDiff(nil).Unchanged(base, base), "an unknown changed-asset set is every asset, not none")
	for _, source := range []string{"base_image", "vm_vuln"} {
		require.Subset(t, none.MetadataKeys, rootCauseMetaKeys[source])
	}
	require.Contains(t, none.MetadataKeys, finding.SecretValidityKey)
	require.Len(t, rootCauseMetaKeys, 2, "a new root-cause source must add its keys to observationMetadataKeys")
}

// Sync must offer enrichment only through the change-aware path: a direct
// offer of everything it observed is what filled the pending table with
// unchanged findings. The chunked recorder offers nothing itself: an offer is
// one change batch and one job, so it is made once per sweep, not per chunk.
// The one offer in sync_stream.go is of a streamed collection's changes, made by
// the sync when neither of its own two will run.
func TestSyncOffersOnlyObservedChangesForEnrichment(t *testing.T) {
	for file, offers := range map[string]int{"sync.go": 2, "sync_recheck.go": 1, "sync_findings.go": 0, "sync_stream.go": 1} {
		src, err := os.ReadFile(file)
		require.NoError(t, err)
		s := string(src)
		require.Equal(t, offers, strings.Count(s, "enqueueObservedChanges(ctx, "), file)
		require.NotContains(t, s, "enqueueEnrichIfCapacity(", file)
		require.NotContains(t, s, "enqueueEnrich(", file)
		require.NotContains(t, s, ".RecordObserved(ctx", file)
	}
}
