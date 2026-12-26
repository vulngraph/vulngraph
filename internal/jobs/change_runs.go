package jobs

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// A sync run is one SyncConnectorArgs job, named by its River job id
// (sync_run_id in the logs). The run id and the run's change origin ride with
// what the sync hands on — pending enrichments, correlate invalidations — so
// every later stage can log the run it served and measure
// graph_change_latency_seconds from the run's origin. change_runs (migration
// 00065) holds each run's origin for the stages that only see the run id.

// Triggers of a sync run: what asked for it.
const (
	syncTriggerPeriodic   = "periodic"
	syncTriggerCloudTrail = "cloudtrail"
	syncTriggerWebhook    = "webhook"
	syncTriggerManual     = "manual"
)

// syncTrigger is what asked for the sync. A job enqueued before triggers were
// recorded is read from what it carries: a probed change, or the schedule.
func syncTrigger(args SyncConnectorArgs) string {
	switch {
	case args.Trigger != "":
		return args.Trigger
	case args.ChangedAt > 0:
		return syncTriggerCloudTrail
	default:
		return syncTriggerPeriodic
	}
}

// syncRun is the job's run id and attempt; zero for a job built without a
// row (tests driving the worker directly).
func syncRun(job *river.Job[SyncConnectorArgs]) (runID int64, attempt int) {
	if job.JobRow == nil {
		return 0, 0
	}
	return job.ID, job.Attempt
}

// syncChangeOrigin is where the run's clock starts: the CloudTrail write a
// probe found, when the sync read every changed scope in full (measured); a
// webhook's arrival, which is when its job was created; otherwise the sync's
// own start, which measures the pipeline but not the time since the change.
func syncChangeOrigin(job *river.Job[SyncConnectorArgs], measured bool, start time.Time) (origin string, ms int64) {
	switch {
	case measured:
		return obs.ChangeOriginCloudTrail, job.Args.ChangedAt
	case syncTrigger(job.Args) == syncTriggerWebhook && job.JobRow != nil && !job.CreatedAt.IsZero():
		return obs.ChangeOriginWebhook, job.CreatedAt.UnixMilli()
	default:
		return obs.ChangeOriginSync, start.UnixMilli()
	}
}

type changeOriginKey struct{}

// withChangeOrigin marks the work under ctx as caused by run's change, so the
// findings it offers for enrichment and the assets it invalidates for
// correlation carry the run and its origin, and their later stages can be
// measured from it. A run with no origin leaves ctx as it is.
func withChangeOrigin(ctx context.Context, run changeRun) context.Context {
	if run.OriginMs <= 0 {
		return ctx
	}
	return context.WithValue(ctx, changeOriginKey{}, run)
}

// changeOriginFrom is ctx's change origin, zero when the work has none.
func changeOriginFrom(ctx context.Context) changeRun {
	o, _ := ctx.Value(changeOriginKey{}).(changeRun)
	return o
}

// argsChange is the change a changed-findings batch carries.
func argsChange(args EnrichChangesArgs) changeRun {
	return changeRun{ID: args.RunID, ConnectorID: args.ConnectorID, Origin: args.Origin, OriginMs: args.ChangedAt}
}

// stamp is in carrying run's change.
func (run changeRun) stamp(in enrichwork.Input) enrichwork.Input {
	in.ChangedAt, in.RunID, in.Origin, in.ConnectorID = run.OriginMs, run.ID, run.Origin, run.ConnectorID
	return in
}

// changeRun is one sync run's change origin. Origin "" with a run is
// unknown: its samples are logged but not measured.
type changeRun struct {
	ID          int64
	ConnectorID string
	Origin      string
	OriginMs    int64
}

// changeRunStore is change_runs: each stage records or reads the runs it
// reached. nil records and measures nothing.
type changeRunStore interface {
	// Record stores a run's origin; a retried attempt starts the run over.
	Record(ctx context.Context, run changeRun) error
	// Synced notes that the run's changed writes have landed.
	Synced(ctx context.Context, runID int64) error
	// Correlated marks the runs a partial correlate covered and returns those
	// it was the first to cover.
	Correlated(ctx context.Context, runIDs []int64) ([]changeRun, error)
	// Visible marks the synced runs whose writes landed before readAt, a
	// rebuild's load-set marker read on the database clock, and returns those
	// not visible before.
	Visible(ctx context.Context, readAt time.Time) ([]changeRun, error)
}

// recordChangeRun stores the run's origin before the sync offers anything
// that carries its id. A failure costs only the run's later samples.
func recordChangeRun(ctx context.Context, runs changeRunStore, run changeRun) {
	if runs == nil || run.ID == 0 {
		return
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), changeRunsTimeout)
	defer cancel()
	if err := runs.Record(writeCtx, run); err != nil {
		log.FromContext(log.WithSyncRun(ctx, run.ID)).Warn().Err(err).
			Msg("change run not recorded; its later stages are not measured")
	}
}

// markRunSynced notes that the run's changed writes landed, so the next graph
// rebuild that starts after now measures it as visible.
func markRunSynced(ctx context.Context, runs changeRunStore, runID int64) {
	if runs == nil || runID == 0 {
		return
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), changeRunsTimeout)
	defer cancel()
	if err := runs.Synced(writeCtx, runID); err != nil {
		log.FromContext(log.WithSyncRun(ctx, runID)).Warn().Err(err).
			Msg("change run not marked synced; its graph visibility is not measured")
	}
}

// observeRunsReached measures the runs a stage reached, read by reach (one of
// changeRunStore's marking reads), at now.
func observeRunsReached(ctx context.Context, metrics *obs.Metrics, stage string, now time.Time, reach func(context.Context) ([]changeRun, error)) {
	readCtx, cancel := context.WithTimeout(ctx, changeRunsTimeout)
	defer cancel()
	runs, err := reach(readCtx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("stage", stage).Msg("change runs unreadable; this stage is not measured")
		return
	}
	observeChangeLatency(ctx, metrics, stage, runs, now)
}

// scoredSamples is one sample per scored input that carries a change, with
// the run, origin kind and connector the input carries. An input with an
// origin but neither run nor kind was admitted before they were kept, when
// the only origin carried was a CloudTrail one. An input with a run but no
// kind is unknown.
func scoredSamples(inputs []enrichwork.Input) []changeRun {
	var out []changeRun
	for _, in := range inputs {
		if in.ChangedAt <= 0 {
			continue
		}
		s := changeRun{ID: in.RunID, ConnectorID: in.ConnectorID, Origin: in.Origin, OriginMs: in.ChangedAt}
		if s.Origin == "" && s.ID == 0 {
			s.Origin = obs.ChangeOriginCloudTrail
		}
		out = append(out, s)
	}
	return out
}

// runLatency is one run's samples reaching a stage: how many, their latency
// range, and when the last one did.
type runLatency struct {
	run      changeRun
	count    int
	min, max float64
	last     time.Time
}

func (r *runLatency) add(o runLatency) {
	r.count += o.count
	r.min, r.max = min(r.min, o.min), max(r.max, o.max)
	if o.last.After(r.last) {
		r.last = o.last
	}
}

// measureChangeLatency records each sample reaching stage now, under its
// origin, and groups the samples by run. A sample of unknown origin is
// grouped, not measured.
func measureChangeLatency(metrics *obs.Metrics, stage string, samples []changeRun, now time.Time) []runLatency {
	var out []runLatency
	at := map[int64]int{}
	for _, s := range samples {
		if s.OriginMs <= 0 {
			continue
		}
		lag := now.Sub(time.UnixMilli(s.OriginMs)).Seconds()
		if s.Origin != "" {
			metrics.ObserveChangeLatency(stage, s.Origin, lag)
		}
		one := runLatency{run: s, count: 1, min: lag, max: lag, last: now}
		if i, ok := at[s.ID]; ok {
			out[i].add(one)
			continue
		}
		at[s.ID] = len(out)
		out = append(out, one)
	}
	return out
}

// observeChangeLatency measures the samples and logs one line per run.
func observeChangeLatency(ctx context.Context, metrics *obs.Metrics, stage string, samples []changeRun, now time.Time) {
	for _, r := range measureChangeLatency(metrics, stage, samples, now) {
		logRunLatency(ctx, stage, r)
	}
}

// logRunLatency is a run's line for a stage: count, latency range and when
// its last sample reached the stage (last_at).
func logRunLatency(ctx context.Context, stage string, r runLatency) {
	origin := r.run.Origin
	if origin == "" {
		origin = "unknown"
	}
	ev := log.FromContext(log.WithSyncRun(ctx, r.run.ID)).Info().Str("stage", stage).Str("origin", origin).
		Int("count", r.count).Float64("min_seconds", r.min).Float64("max_seconds", r.max).Time("last_at", r.last)
	if r.run.ConnectorID != "" {
		ev = ev.Str("connector_id", r.run.ConnectorID)
	}
	ev.Msg("change latency: change to " + strings.ReplaceAll(stage, "_", " "))
}

// scoredLineEvery is the most often one run's finding_scored line is logged.
// A large first sync scores its findings over hundreds of pages; a line per
// page would be hundreds of lines for the one run.
const scoredLineEvery = 30 * time.Second

// scoredLineRuns bounds the runs folded at once; past it every folded run is
// logged.
const scoredLineRuns = 1024

// ScoredLines folds a run's finding_scored samples across pages into at most
// one line per run per scoredLineEvery. A run's first page is logged at once;
// what its later pages add is logged when its interval has passed, by the next
// page any run scores or by Run's tick on a quiet worker, and Flush logs what
// is still folded when the worker stops. last_at says when the run's last
// folded sample was scored. The metric is observed per finding regardless.
// nil logs each page.
type ScoredLines struct {
	mu      sync.Mutex
	every   time.Duration
	pending map[int64]*runLatency
	logged  map[int64]time.Time
}

// NewScoredLines is the worker's fold of finding_scored lines. The worker runs
// its Run for the process lifetime and calls Flush once its client has stopped.
func NewScoredLines() *ScoredLines {
	return &ScoredLines{every: scoredLineEvery, pending: map[int64]*runLatency{}, logged: map[int64]time.Time{}}
}

// observe measures a scored page's samples and logs the runs that are due.
func (l *ScoredLines) observe(ctx context.Context, metrics *obs.Metrics, samples []changeRun, now time.Time) {
	runs := measureChangeLatency(metrics, obs.ChangeStageScored, samples, now)
	if l == nil {
		for _, r := range runs {
			logRunLatency(ctx, obs.ChangeStageScored, r)
		}
		return
	}
	l.mu.Lock()
	for _, r := range runs {
		if p, ok := l.pending[r.run.ID]; ok {
			p.add(r)
		} else {
			l.pending[r.run.ID] = &r
		}
	}
	due := l.takeDue(now, len(l.pending) > scoredLineRuns)
	l.mu.Unlock()
	logScoredLines(ctx, due)
}

// Run logs the folded runs whose interval has passed, every interval, until
// ctx is done: a run's tail is logged within two intervals of its last page
// even when no other page is scored. It still logs at most one line per run
// per interval.
func (l *ScoredLines) Run(ctx context.Context) {
	ticker := time.NewTicker(l.every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			l.flushDue(ctx, now)
		}
	}
}

// Flush logs every folded run now, whatever its interval: the worker calls it
// once its client has stopped, so no scored page's line is lost at shutdown.
func (l *ScoredLines) Flush(ctx context.Context) {
	l.mu.Lock()
	due := l.takeDue(time.Now(), true)
	l.mu.Unlock()
	logScoredLines(ctx, due)
}

func (l *ScoredLines) flushDue(ctx context.Context, now time.Time) {
	l.mu.Lock()
	due := l.takeDue(now, false)
	l.mu.Unlock()
	logScoredLines(ctx, due)
}

// takeDue removes and returns the folded runs due at now (all of them with
// all), and forgets the runs whose last line is an interval old with nothing
// folded since. l.mu must be held.
func (l *ScoredLines) takeDue(now time.Time, all bool) []runLatency {
	var due []runLatency
	for id, p := range l.pending {
		if at, ok := l.logged[id]; all || !ok || now.Sub(at) >= l.every {
			due = append(due, *p)
			delete(l.pending, id)
			l.logged[id] = now
		}
	}
	for id, at := range l.logged {
		if _, waiting := l.pending[id]; !waiting && now.Sub(at) >= l.every {
			delete(l.logged, id)
		}
	}
	slices.SortFunc(due, func(a, b runLatency) int { return cmp.Compare(a.run.ID, b.run.ID) })
	return due
}

func logScoredLines(ctx context.Context, due []runLatency) {
	for _, r := range due {
		logRunLatency(ctx, obs.ChangeStageScored, r)
	}
}
