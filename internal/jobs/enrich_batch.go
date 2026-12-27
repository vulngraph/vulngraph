package jobs

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type batchEnrichmentFindingReader interface {
	ByIDs(context.Context, []string) ([]finding.Finding, error)
	BySourceIDs(context.Context, string, []string) ([]finding.Finding, error)
	// ResolutionStates is the resolution recheck's narrow read: whether each
	// stored finding is resolved, never its row.
	ResolutionStates(context.Context, []string) (map[string]bool, error)
}

type batchEnricher interface {
	EnrichBatch(context.Context, []finding.Finding) ([]enrich.Score, error)
}
type batchEnrichCache interface {
	GetBatch(context.Context, []string) (map[string]enrichcache.Entry, error)
	PutBatch(context.Context, []enrichcache.Entry) error
	CompleteBatch(context.Context, string, []enrichcache.Entry) error
	BeginBatch(context.Context, string, []enrichcache.ExpectedEntry) error
}

type batchEnrichmentProcessor struct {
	worker   *EnrichWorker
	findings batchEnrichmentFindingReader
	// now is the clock the preparation budget is measured on; nil is time.Now.
	now func() time.Time
}

// Preparing a finding reads its graph signals, a few reads each, so a page
// prepared whole could outlive the job's deadline: it failed with "prepare:
// context deadline exceeded", or ran out in scoring's KEV re-read, and nothing
// it had prepared was kept. Preparation now stops starting findings once
// prepareBudget is spent, or scoreReserve before the job's deadline, whichever
// is first; the prepared prefix is scored and persisted in the time left, and
// only it is reported done.
const (
	prepareBudget = 60 * time.Second
	scoreReserve  = 90 * time.Second
)

// ProcessEnrichment is one bounded scoring unit. The caller owns durable work
// revisions, retries and capacity admission; this method never acknowledges
// work. done is how many leading inputs were handled (scored, or found to need
// nothing, or deleted): the caller acknowledges exactly those, and the rest
// stay pending for its next slice. The first finding is always prepared, so a
// shard cannot stall on a slow one.
func (b *batchEnrichmentProcessor) ProcessEnrichment(ctx context.Context, inputs []enrichwork.Input) (done int, err error) {
	if len(inputs) > enrich.MaxBatchFindings {
		return 0, fmt.Errorf("ProcessEnrichment: too many findings")
	}
	rows, err := b.fetch(ctx, inputs)
	if err != nil {
		return 0, err
	}
	stop := b.prepareStop(ctx)
	ctx = b.worker.preloadGraphPage(ctx, rows)
	preparedScorer, peers := b.worker.preparePeers(ctx, rows)
	scorer, ok := preparedScorer.(batchEnricher)
	if !ok {
		return 0, fmt.Errorf("ProcessEnrichment: batch scorer unavailable")
	}
	ids := make([]string, len(rows))
	for i, f := range rows {
		ids[i] = f.ID
	}
	cache := b.worker.readEnrichmentCache(ctx, ids)
	prepared := make([]preparedEnrichmentWork, 0, len(rows))
	toScore := make([]finding.Finding, 0, len(rows))
	done = len(inputs)
	for i, f := range rows {
		if err := ctx.Err(); err != nil {
			return 0, fmt.Errorf("ProcessEnrichment: prepare: %w", err)
		}
		if i > 0 && !b.clock().Before(stop) {
			done = inputIndex(inputs, f.ID)
			break
		}
		if f.Resolved() || f.AlertOnly() {
			continue
		}
		cached, hit := cache[f.ID]
		p, skip := b.worker.prepareEnrichment(ctx, f, cached, hit, peers[f.ID])
		if skip {
			continue
		}
		prepared = append(prepared, p)
		toScore = append(toScore, f)
	}
	if len(toScore) > 0 {
		if err := b.score(ctx, scorer, prepared, toScore); err != nil {
			return 0, err
		}
	}
	// Every handled input's finding is now current: scored, skipped as
	// already current, resolved or deleted.
	b.worker.scored.observe(ctx, b.worker.metrics, scoredSamples(inputs[:done]), b.clock())
	return done, nil
}

// GraphPagePreloader is a GraphContextProvider that reads a whole page's
// graph context in one call (a remote graph engine). The context it returns
// carries the answers to every graph read the page's findings make, from one
// graph generation; a failed read leaves them all answering as an
// unavailable engine.
type GraphPagePreloader interface {
	PreloadGraphPage(ctx context.Context, resourceIDs []string) context.Context
}

// PrivescPagePreloader is a GraphContextProvider that reads the ClickHouse
// privesc counts of a whole page's resources in one call. The context it
// returns answers PrivescBucket for those resources; a failed read leaves
// them unmeasured.
type PrivescPagePreloader interface {
	PreloadPrivescPage(ctx context.Context, resourceIDs []string) context.Context
}

// ExposurePagePreloader is a GraphContextProvider that reads the ClickHouse
// confirmed exposure of a whole page's resources in one call. The context it
// returns answers IsExposedEdge for those resources; a failed read leaves them
// unmeasured, never "not exposed".
type ExposurePagePreloader interface {
	PreloadExposurePage(ctx context.Context, resourceIDs []string) context.Context
}

// preloadGraphPage reads the page's graph context when the provider can
// batch it (the in-process engine reads each finding's as it goes), then the
// privesc counts and the exposure the graph does not answer, so no finding
// reads its resource alone. The ClickHouse reads run after the graph read
// because they ask the page's graph first.
func (w *EnrichWorker) preloadGraphPage(ctx context.Context, rows []finding.Finding) context.Context {
	ids := pageResourceIDs(rows)
	if len(ids) == 0 {
		return ctx
	}
	if p, ok := w.graph.(GraphPagePreloader); ok {
		ctx = p.PreloadGraphPage(ctx, ids)
	}
	if p, ok := w.graph.(PrivescPagePreloader); ok {
		ctx = p.PreloadPrivescPage(ctx, ids)
	}
	if p, ok := w.graph.(ExposurePagePreloader); ok {
		ctx = p.PreloadExposurePage(ctx, ids)
	}
	return ctx
}

// pageResourceIDs is the page's distinct resources, in first-seen order.
func pageResourceIDs(rows []finding.Finding) []string {
	seen := make(map[string]bool, len(rows))
	ids := make([]string, 0, len(rows))
	for _, f := range rows {
		if f.ResourceID != "" && !seen[f.ResourceID] {
			seen[f.ResourceID] = true
			ids = append(ids, f.ResourceID)
		}
	}
	return ids
}

func (b *batchEnrichmentProcessor) clock() time.Time {
	if b.now == nil {
		return time.Now()
	}
	return b.now()
}

// prepareStop is when preparation stops starting findings: prepareBudget from
// now, or scoreReserve before the job's deadline, whichever is first.
func (b *batchEnrichmentProcessor) prepareStop(ctx context.Context) time.Time {
	stop := b.clock().Add(prepareBudget)
	if deadline, ok := ctx.Deadline(); ok && deadline.Add(-scoreReserve).Before(stop) {
		stop = deadline.Add(-scoreReserve)
	}
	return stop
}

// inputIndex is the position of id in inputs. fetch keeps input order, so
// every input before it was handled or is a deleted finding.
func inputIndex(inputs []enrichwork.Input, id string) int {
	return slices.IndexFunc(inputs, func(in enrichwork.Input) bool { return in.ID == id })
}

// score scores the prepared findings and persists them: the unfinished cache
// marker, the resolution recheck, every tail, then the cache completion.
func (b *batchEnrichmentProcessor) score(ctx context.Context, scorer batchEnricher, prepared []preparedEnrichmentWork, toScore []finding.Finding) error {
	token := enrichcache.PendingBatchPrefix + uuid.NewString()
	if err := b.beginCache(ctx, token, prepared); err != nil {
		if errors.Is(err, enrichcache.ErrBatchChanged) {
			return river.JobSnooze(100 * time.Millisecond)
		}
		return err
	}
	scores, err := scorer.EnrichBatch(ctx, toScore)
	if err != nil {
		return fmt.Errorf("ProcessEnrichment: scoring: %w", err)
	}
	if len(scores) != len(prepared) {
		return fmt.Errorf("ProcessEnrichment: scorer result count mismatch")
	}
	// Resolve/delete can race scoring. One fresh bounded read of the alertable
	// findings' resolution (not their rows) covers them; failure retains
	// pending work and emits no downstream alerts.
	var recheck []string
	for i, score := range scores {
		if alertable(score) {
			recheck = append(recheck, prepared[i].finding.ID)
		}
	}
	resolved := map[string]bool{}
	if len(recheck) > 0 {
		var err error
		resolved, err = b.findings.ResolutionStates(dbutil.ReadOwnWrites(ctx), recheck)
		if err != nil {
			return fmt.Errorf("ProcessEnrichment: resolution recheck: %w", err)
		}
	}
	var entries []enrichcache.Entry
	keep := make([]bool, len(scores))
	for i, score := range scores {
		p := prepared[i]
		if alertable(score) {
			if isResolved, exists := resolved[p.finding.ID]; !exists || isResolved {
				continue
			}
		}
		keep[i] = true
		storedFP, storedCtxFP := b.worker.storedFingerprints(ctx, p, score)
		entries = append(entries, enrichcache.Entry{FindingID: p.finding.ID, InputFP: storedFP, ContextFP: storedCtxFP,
			ScoreBand: string(score.Band), EnrichedAt: b.worker.cacheStamp(p.finding.ID, score), Graph: p.graph, Key: keyOf(p.finding)})
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("ProcessEnrichment: interrupted after scoring: %w", err)
	}
	for i, score := range scores {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("ProcessEnrichment: interrupted before tail: %w", err)
		}
		if !keep[i] {
			continue
		}
		if err := b.worker.finishEnrichment(ctx, prepared[i], score, false); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("ProcessEnrichment: interrupted after tails: %w", err)
	}
	b.completeCache(ctx, token, entries)
	return ctx.Err()
}

func (b *batchEnrichmentProcessor) fetch(ctx context.Context, inputs []enrichwork.Input) ([]finding.Finding, error) {
	groups := map[string][]string{}
	seen := map[string]bool{}
	for _, input := range inputs {
		if input.ID == "" || seen[input.ID] {
			return nil, fmt.Errorf("ProcessEnrichment: empty or duplicate finding ID")
		}
		seen[input.ID] = true
		groups[input.Source] = append(groups[input.Source], input.ID)
	}
	sources := make([]string, 0, len(groups))
	for source := range groups {
		sources = append(sources, source)
	}
	sort.Strings(sources)
	// A row missing here is dropped from the batch as deleted, so the read must
	// see findings the ingest inserted on another connection.
	ctx = dbutil.ReadOwnWrites(ctx)
	byID := make(map[string]finding.Finding, len(inputs))
	for _, source := range sources {
		var rows []finding.Finding
		var err error
		if source == "" {
			rows, err = b.findings.ByIDs(ctx, groups[source])
		} else {
			rows, err = b.findings.BySourceIDs(ctx, source, groups[source])
		}
		if err != nil {
			return nil, fmt.Errorf("ProcessEnrichment: hydrate: %w", err)
		}
		for _, row := range rows {
			if !seen[row.ID] {
				return nil, fmt.Errorf("ProcessEnrichment: unexpected finding ID")
			}
			byID[row.ID] = row
		}
	}
	out := make([]finding.Finding, 0, len(inputs))
	for _, input := range inputs {
		if row, exists := byID[input.ID]; exists {
			out = append(out, row)
		}
	}
	return out, nil
}

func (w *EnrichWorker) readEnrichmentCache(ctx context.Context, ids []string) map[string]enrichcache.Entry {
	if w.cache == nil {
		return nil
	}
	if cache, ok := w.cache.(batchEnrichCache); ok {
		rows, err := cache.GetBatch(ctx, ids)
		if err == nil {
			return rows
		}
		return nil // Same cache-read failure policy as singleton work.
	}
	rows := make(map[string]enrichcache.Entry, len(ids))
	for _, id := range ids {
		if entry, err := w.cache.Get(ctx, id); err == nil {
			rows[id] = entry
		}
	}
	return rows
}

// Begin with an unmatchable, non-fresh marker before any persisted score can
// turn an old score-zero cache hit into a skip. The unique token also prevents
// completion from undoing a failed-alert or concurrent explicit invalidation.
func (b *batchEnrichmentProcessor) beginCache(ctx context.Context, token string, prepared []preparedEnrichmentWork) error {
	if b.worker.cache == nil {
		return nil
	}
	cache, ok := b.worker.cache.(batchEnrichCache)
	if !ok {
		return fmt.Errorf("ProcessEnrichment: conditional batch cache unavailable")
	}
	expected := make([]enrichcache.ExpectedEntry, len(prepared))
	for i, p := range prepared {
		expected[i] = enrichcache.ExpectedEntry{FindingID: p.finding.ID, Entry: p.cached, Exists: p.cacheHit}
	}
	if err := cache.BeginBatch(ctx, token, expected); err != nil {
		return fmt.Errorf("ProcessEnrichment: mark unfinished cache work: %w", err)
	}
	return nil
}

func (b *batchEnrichmentProcessor) completeCache(ctx context.Context, token string, entries []enrichcache.Entry) {
	if b.worker.cache == nil || len(entries) == 0 {
		return
	}
	cache := b.worker.cache.(batchEnrichCache) // Validated by beginCache before scoring.
	if err := cache.CompleteBatch(ctx, token, entries); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("enrich cache completion failed; next sweep retries")
	}
}
