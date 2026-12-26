package jobs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/internal/worklimit"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// How often an engine polls for refresh requests, and by how much each wait is
// varied so replicas started together do not poll at the same moment.
const (
	engineRefreshInterval = 10 * time.Second
	engineRefreshJitter   = 3 * time.Second
)

// Retry waits after a failed sync, and before the first sync when nothing has
// been built in this process yet: the same 5 s doubling to 2 min the boot-time
// retry loops used.
const (
	engineRetryBase = 5 * time.Second
	engineRetryMax  = 2 * time.Minute
)

// DefaultPartialRefreshInterval is the least time between an engine's syncs
// for partial correlates (GRAPH_PARTIAL_REFRESH_INTERVAL). A sync wave emits
// about one partial a minute, and each sync reads the whole load set and may
// rebuild for minutes on the heavy graph lane, so partials are debounced; a
// full sweep's request still syncs at once.
const DefaultPartialRefreshInterval = 5 * time.Minute

// A sync for a partial waits a further random 30–60 s on each replica, so the
// replicas' load-set reads do not land on ClickHouse together.
const (
	partialStaggerMin = 30 * time.Second
	partialStaggerMax = 60 * time.Second
)

// A tracked refresh waits, for at most trackedRefreshWait, until every replica
// heard from within engineReplicaWindow covers its request. Each replica
// heartbeats every engineHeartbeatInterval whatever it is doing (building,
// failing, idle), so one that is building or failing keeps beating and blocks
// the confirmation, never drops out. Only a replica that missed five beats in
// a row (it crashed) or deregistered on a clean shutdown stops counting, so a
// crash holds tracked refreshes, and their graph lane slots, for about two and
// a half minutes, not the whole wait.
const (
	trackedRefreshWait      = 15 * time.Minute
	engineHeartbeatInterval = 30 * time.Second
	engineReplicaWindow     = 5 * engineHeartbeatInterval
	replicaPollInterval     = 2 * time.Second
)

// coveredUnknown is the coverage a replica records before any sync it could
// count: below every request number, so it never confirms one.
const coveredUnknown = -1

// ErrReplicasUnconfirmed: this engine built the requested graph, but not every
// live replica confirmed it within the wait, so whether all of them serve it
// is unknown.
var ErrReplicasUnconfirmed = errors.New("jobs: not every graph engine replica confirmed the refresh")

// GraphRefreshCounter is the graph_refresh_requests row in Postgres.
// *graphstore.PGRefreshRequestRepo implements it.
type GraphRefreshCounter interface {
	// RequestRefresh records one more full request and returns its number.
	RequestRefresh(ctx context.Context) (int64, error)
	// RequestPartialRefresh records one more partial-correlate request.
	RequestPartialRefresh(ctx context.Context) error
	// RefreshRequested returns the latest full and partial request numbers.
	RefreshRequested(ctx context.Context) (full, partial int64, err error)
}

// EngineReplicaRegistry is the graph_engine_replicas table: what each engine
// replica's last sync covered. *graphstore.PGRefreshRequestRepo implements it.
type EngineReplicaRegistry interface {
	RecordReplica(ctx context.Context, engineID string, covered int64) error
	LiveReplicas(ctx context.Context, window time.Duration) (map[string]int64, error)
	DeregisterReplica(ctx context.Context, engineID string) error
}

// LoadSetVersionReader reports the load-set marker (internal/app/loadset).
type LoadSetVersionReader interface {
	LoadSetState(ctx context.Context) (version uint64, writesOpen bool, readAt time.Time, err error)
}

// GraphRefreshRequester is how a correlate asks the graph engines to refresh.
type GraphRefreshRequester interface {
	Request(ctx context.Context) error        // a full sweep: sync at once
	RequestPartial(ctx context.Context) error // a partial: debounced
}

// EngineRefresher keeps one process's in-memory graph current by pulling, not
// by being told: engineRefreshLoop polls the graph_refresh_requests counters
// (which correlate increments) and syncs when they moved since this engine's
// last successful sync. Each replica does this on its own, so two or more can
// serve the graph and nothing has to choose which one rebuilds. The sync is
// the existing digest-gated one (SyncIfLoadSetChanged).
//
// A request number is covered only by a sync that started after it was
// recorded: the counters are read before the sync starts, so a request that
// lands during a build is seen as new afterwards and builds again (the old
// RefreshID rule, "a running rebuild may have taken its snapshot before this
// correlation finished").
type EngineRefresher struct {
	syncer         EngineSyncer
	state          EngineState
	counter        GraphRefreshCounter
	marker         LoadSetVersionReader
	replicas       EngineReplicaRegistry // nil: this process is the only engine
	id             string
	interval       time.Duration
	jitter         time.Duration
	retryBase      time.Duration
	retryMax       time.Duration
	partialEvery   time.Duration
	replicaPoll    time.Duration
	heartbeatEvery time.Duration
	deregistering  atomic.Bool    // set once shutdown starts: no beat may re-insert the row
	deregistered   chan struct{}  // closed once the row is deleted, or deletion was given up
	metrics        *obs.Metrics   // nil: graph visibility not measured
	runs           changeRunStore // nil: graph visibility not measured
	stagger        func() time.Duration
	now            func() time.Time
	wake           chan struct{}
	slot           chan struct{} // one sync at a time, waited for with the caller's ctx

	mu           sync.Mutex
	built        int64     // the full request number the last successful sync covered
	builtPartial int64     // likewise, the partial request number
	builtKnown   bool      // false until a sync succeeded with readable counters
	marked       uint64    // the marker version read before the last successful sync
	lastSync     time.Time // when the last successful sync completed
	partialAt    time.Time // when a pending partial request may sync; zero: none pending
}

// NewEngineRefresher builds the refresher for this process's graph. syncer and
// state are the graph itself; counter, marker and replicas are Postgres.
func NewEngineRefresher(syncer EngineSyncer, state EngineState, counter GraphRefreshCounter, marker LoadSetVersionReader, replicas EngineReplicaRegistry) *EngineRefresher {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return &EngineRefresher{
		syncer: syncer, state: state, counter: counter, marker: marker, replicas: replicas,
		id:       hex.EncodeToString(b),
		interval: engineRefreshInterval, jitter: engineRefreshJitter,
		retryBase: engineRetryBase, retryMax: engineRetryMax,
		partialEvery: DefaultPartialRefreshInterval, replicaPoll: replicaPollInterval,
		heartbeatEvery: engineHeartbeatInterval, deregistered: make(chan struct{}),
		stagger: func() time.Duration {
			return partialStaggerMin + time.Duration(mrand.Int64N(int64(partialStaggerMax-partialStaggerMin)))
		},
		now:  time.Now,
		wake: make(chan struct{}, 1), slot: make(chan struct{}, 1),
	}
}

// WithPartialRefreshInterval sets the least time between syncs for partial
// correlates; zero or less keeps the default.
func (r *EngineRefresher) WithPartialRefreshInterval(d time.Duration) *EngineRefresher {
	if d > 0 {
		r.partialEvery = d
	}
	return r
}

// Request records a full refresh request and wakes this process's loop, so an
// engine in the same process as correlate refreshes at once rather than at
// its next poll. Other replicas see the request when they next poll.
func (r *EngineRefresher) Request(ctx context.Context) error {
	if _, err := r.counter.RequestRefresh(ctx); err != nil {
		return fmt.Errorf("EngineRefresher.Request: %w", err)
	}
	r.poke()
	return nil
}

// RequestPartial records a partial-correlate request. Engines debounce these.
func (r *EngineRefresher) RequestPartial(ctx context.Context) error {
	if err := r.counter.RequestPartialRefresh(ctx); err != nil {
		return fmt.Errorf("EngineRefresher.RequestPartial: %w", err)
	}
	r.poke()
	return nil
}

func (r *EngineRefresher) poke() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// RequestAndWait records a full request, syncs this process's graph after it,
// and then waits until every live engine replica (heard from within
// engineReplicaWindow, by heartbeat or poll) reports a sync covering the
// request. A tracked resource refresh uses it for
// its worker_graph stage. A replica that does not confirm within the wait
// gives ErrReplicasUnconfirmed: whether every replica serves the change is
// unknown, which is not the same as ready.
func (r *EngineRefresher) RequestAndWait(ctx context.Context) error {
	n, err := r.counter.RequestRefresh(ctx)
	if err != nil {
		return fmt.Errorf("EngineRefresher.RequestAndWait: %w", err)
	}
	if err := r.acquire(ctx); err != nil {
		return fmt.Errorf("EngineRefresher.RequestAndWait: %w", err)
	}
	built, ok := r.covered()
	if !ok || built < n {
		err = r.refreshHeld(ctx)
	}
	r.release()
	if err != nil {
		return err
	}
	if built, ok := r.covered(); !ok || built < n {
		return fmt.Errorf("EngineRefresher.RequestAndWait: %w: this engine could not read the refresh requests", ErrReplicasUnconfirmed)
	}
	if r.replicas == nil {
		return nil
	}
	return r.awaitReplicas(ctx, n)
}

func (r *EngineRefresher) awaitReplicas(ctx context.Context, n int64) error {
	ctx, cancel := context.WithTimeout(ctx, trackedRefreshWait)
	defer cancel()
	for {
		live, err := r.replicas.LiveReplicas(ctx, engineReplicaWindow)
		if err == nil && allCover(live, n) {
			return nil
		}
		timer := time.NewTimer(r.replicaPoll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("EngineRefresher.RequestAndWait: %w: %d live replicas, request %d", ErrReplicasUnconfirmed, len(live), n)
		case <-timer.C:
		}
	}
}

// allCover reports whether every replica covers request n. No replica at all
// is not confirmation: this engine records itself before waiting.
func allCover(live map[string]int64, n int64) bool {
	if len(live) == 0 {
		return false
	}
	for _, covered := range live {
		if covered < n {
			return false
		}
	}
	return true
}

// Refresh runs one sync now, waiting for one already running. The boot-time
// build runs through it, so the loop knows what that build covered.
func (r *EngineRefresher) Refresh(ctx context.Context) error {
	if err := r.acquire(ctx); err != nil {
		return fmt.Errorf("EngineRefresher.Refresh: %w", err)
	}
	defer r.release()
	return r.refreshHeld(ctx)
}

func (r *EngineRefresher) acquire(ctx context.Context) error {
	select {
	case r.slot <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *EngineRefresher) release() { <-r.slot }

func (r *EngineRefresher) covered() (int64, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.built, r.builtKnown
}

// refreshHeld syncs once; the caller holds the slot. The counters and the
// marker are read BEFORE the sync, so a request recorded while it runs is not
// mistaken for covered.
func (r *EngineRefresher) refreshHeld(ctx context.Context) error {
	readBefore := r.syncReadAt()
	full, partial, reqErr := r.counter.RefreshRequested(ctx)
	version, _, _, markErr := r.marker.LoadSetState(ctx)
	syncCtx, cancel := engineSyncContext(ctx, r.state)
	defer cancel()
	if err := r.syncer.Sync(syncCtx); err != nil {
		return err
	}
	r.mu.Lock()
	// Unreadable counters cover nothing: the next poll that can read them
	// syncs again rather than treating the requests as served.
	r.builtKnown = reqErr == nil
	if reqErr == nil {
		r.built, r.builtPartial = full, partial
	}
	if markErr == nil {
		r.marked = version
	} else {
		r.marked = 0
	}
	// The partial debounce counts from completion: a build that takes most
	// of the interval must not be followed by another at once.
	r.lastSync, r.partialAt = r.now(), time.Time{}
	r.mu.Unlock()
	r.heartbeat(ctx)
	r.observeVisible(ctx, readBefore)
	return nil
}

// measureVisibility makes every successful sync measure the graph_visible
// change-latency stage (#409): which sync runs' writes the graph now holds.
func (r *EngineRefresher) measureVisibility(metrics *obs.Metrics, runs changeRunStore) {
	r.metrics, r.runs = metrics, runs
}

// observeVisible counts a run visible when its writes landed before this sync
// read the load-set marker, after its admission wait (SyncReadAt). Both are
// database-clock times: change_runs.synced_at is stamped by Postgres, and so
// is the marker read, so worker clock skew cannot move a run either way. A
// sync with no reading of its own (the marker unreadable, or SyncReadAt no
// later than readBefore, the reading before it ran) measures nothing: the
// runs wait for the next sync that has one.
func (r *EngineRefresher) observeVisible(ctx context.Context, readBefore time.Time) {
	if r.runs == nil || r.state == nil {
		return
	}
	visibleFrom := r.state.SyncReadAt()
	if visibleFrom.IsZero() || !visibleFrom.After(readBefore) {
		return
	}
	observeRunsReached(ctx, r.metrics, obs.ChangeStageGraphVisible, time.Now(), func(ctx context.Context) ([]changeRun, error) {
		return r.runs.Visible(ctx, visibleFrom)
	})
}

// syncReadAt is the state's last marker reading, zero without a state.
func (r *EngineRefresher) syncReadAt() time.Time {
	if r.state == nil {
		return time.Time{}
	}
	return r.state.SyncReadAt()
}

// heartbeat records that this replica is live and what it covers, so a
// tracked refresh waits for it. Before any counted sync it covers nothing.
func (r *EngineRefresher) heartbeat(ctx context.Context) {
	if r.replicas == nil || r.deregistering.Load() {
		return
	}
	built, known := r.covered()
	if !known {
		built = coveredUnknown
	}
	if err := r.replicas.RecordReplica(ctx, r.id, built); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("graph engine: could not record this replica's build")
	}
}

// engineSyncContext bounds one sync the way the graph_rebuild job did: the
// admission wait cannot use up the time the build needs, and an empty graph
// goes ahead of waiting feed refreshes, since there is nothing to serve.
func engineSyncContext(ctx context.Context, state EngineState) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(ctx, graphAdmission+graphExecution)
	deadline, _ := ctx.Deadline()
	syncCtx := worklimit.WithLatestStart(ctx, deadline.Add(-graphExecution))
	if engineStateNeedsBuild(state) {
		syncCtx = worklimit.WithAdmissionPriority(syncCtx)
	}
	return syncCtx, cancel
}

// due reports whether this engine should sync now, and why.
//
//   - Nothing is ready: keep building until something is (an empty estate
//     needs two matching builds before it reads as ready).
//   - No sync has been counted yet (a snapshot warm start must still catch up,
//     or the counters were unreadable).
//   - The full counter moved: a full sweep completed, so sync at once.
//   - The partial counter moved: sync once the partial interval has passed
//     since the last sync and this replica's stagger delay has run out.
//   - The graph holds no assets and the load-set marker moved: the first
//     assets of an estate are served even if the correlate's request was lost.
func (r *EngineRefresher) due(ctx context.Context) (bool, string) {
	if !r.state.Ready() {
		return true, "not_ready"
	}
	if _, known := r.covered(); !known {
		return true, "not_counted"
	}
	full, partial, err := r.counter.RefreshRequested(ctx)
	if err != nil {
		// Unknown is not unchanged, but a sync cannot tell either: the graph
		// keeps its last build, and its build time ages in the status.
		log.FromContext(ctx).Warn().Err(err).Msg("graph engine: refresh requests unreadable — keeping the current graph")
		return false, ""
	}
	r.mu.Lock()
	builtFull, builtPartial, scheduled := r.built, r.builtPartial, !r.partialAt.IsZero()
	r.mu.Unlock()
	if full != builtFull {
		return true, "requested"
	}
	if partial != builtPartial {
		var stagger time.Duration
		if !scheduled && r.otherReplicasLive(ctx) {
			stagger = r.stagger()
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		now := r.now()
		if r.partialAt.IsZero() {
			r.partialAt = now.Add(stagger)
			if earliest := r.lastSync.Add(r.partialEvery); earliest.After(r.partialAt) {
				r.partialAt = earliest
			}
		}
		if !now.Before(r.partialAt) {
			return true, "partial"
		}
		return false, ""
	}
	if r.state.NodeCount() > 0 {
		return false, ""
	}
	version, _, _, err := r.marker.LoadSetState(ctx)
	r.mu.Lock()
	marked := r.marked
	r.mu.Unlock()
	if err != nil || version != marked {
		return true, "empty_graph_load_set_moved"
	}
	return false, ""
}

// otherReplicasLive reports whether another engine replica is live, so this
// one staggers its partial syncs against it. A single engine (the default,
// in-process) syncs without the delay. An unreadable registry staggers.
func (r *EngineRefresher) otherReplicasLive(ctx context.Context) bool {
	if r.replicas == nil {
		return false
	}
	live, err := r.replicas.LiveReplicas(ctx, engineReplicaWindow)
	if err != nil {
		return true
	}
	for id := range live {
		if id != r.id {
			return true
		}
	}
	return false
}

// RunHeartbeat records this replica as live every engineHeartbeatInterval,
// including while a sync runs or keeps failing, until ctx ends; then it
// deregisters, so a clean restart leaves no replica for tracked refreshes to
// wait for.
func (r *EngineRefresher) RunHeartbeat(ctx context.Context) {
	defer close(r.deregistered)
	if r.replicas == nil {
		return
	}
	ticker := time.NewTicker(r.heartbeatEvery)
	defer ticker.Stop()
	for {
		r.heartbeat(ctx)
		select {
		case <-ctx.Done():
			// No beat after this, so a tracked refresh finishing during the
			// River stop cannot re-insert the row.
			r.deregistering.Store(true)
			stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), engineDeregisterTimeout)
			defer cancel()
			if err := r.replicas.DeregisterReplica(stop, r.id); err != nil {
				log.FromContext(ctx).Warn().Err(err).Msg("graph engine: could not deregister this replica")
			}
			return
		case <-ticker.C:
		}
	}
}

// engineDeregisterTimeout bounds the deregistering DELETE at shutdown.
const engineDeregisterTimeout = 5 * time.Second

// AwaitDeregistered waits, at most engineDeregisterTimeout, for RunHeartbeat
// to have deleted this replica's row, so the process does not exit with its
// row left for tracked refreshes to wait on.
func (r *EngineRefresher) AwaitDeregistered() {
	select {
	case <-r.deregistered:
	case <-time.After(engineDeregisterTimeout):
	}
}

// Poll is one turn of the loop: it syncs when due, and reports whether it
// tried, why, and the sync's error.
func (r *EngineRefresher) Poll(ctx context.Context) (synced bool, reason string, err error) {
	due, reason := r.due(ctx)
	if !due {
		r.heartbeat(ctx)
		return false, "", nil
	}
	start := time.Now()
	if err := r.Refresh(ctx); err != nil {
		return true, reason, err
	}
	log.FromContext(ctx).Info().Str("reason", reason).Dur("elapsed", time.Since(start)).Msg("graph engine refreshed")
	return true, reason, nil
}

// Run is engineRefreshLoop: poll, and sync when due, until ctx ends. A failed
// sync, and one that could not read the counters, is retried with backoff,
// never dropped, since the graph is rebuilt only on request. A wake (an
// in-process request) does not cut a backoff short.
func (r *EngineRefresher) Run(ctx context.Context) {
	failures := 0
	wait := r.jittered(r.interval)
	if _, known := r.covered(); !known {
		wait = r.jittered(r.retryBase)
	}
	holdUntil := time.Time{}
	for {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-r.wake:
			timer.Stop()
			if rest := time.Until(holdUntil); rest > 0 {
				wait = rest
				continue
			}
		case <-timer.C:
		}
		synced, reason, err := r.Poll(ctx)
		_, known := r.covered()
		switch {
		case ctx.Err() != nil:
			return
		case err == nil && (known || !synced):
			failures, wait, holdUntil = 0, r.jittered(r.interval), time.Time{}
			continue
		case err != nil && errors.Is(err, worklimit.ErrDeferred) && !errors.Is(err, worklimit.ErrNoHeadroom):
			// Admission said not yet, and nothing was read: ask again soon.
			wait = worklimit.RetryAfter
		default:
			// A failed sync, or one that could not read the counters (before
			// migration 00067, or with Postgres down): each would otherwise
			// repeat a whole load-set read every poll.
			failures++
			wait = min(r.retryBase<<min(failures-1, 8), r.retryMax)
			log.FromContext(ctx).Warn().Err(err).Str("reason", reason).Bool("counted", known).Dur("next_retry", wait).
				Msg("graph engine refresh failed or uncounted — graph queries may be stale")
		}
		holdUntil = time.Now().Add(wait)
	}
}

// jittered varies d by up to ±jitter, and never shortens it by more than half.
func (r *EngineRefresher) jittered(d time.Duration) time.Duration {
	if r.jitter <= 0 {
		return d
	}
	return max(d+time.Duration(mrand.Int64N(int64(2*r.jitter)))-r.jitter, d/2)
}

// graphRefreshRequest is how a correlate asks for a graph refresh: through
// this process's refresher when it holds the graph (which also wakes it at
// once), else straight to the counters for engines elsewhere. Nil when
// neither is wired.
func graphRefreshRequest(deps Deps) GraphRefreshRequester {
	switch {
	case deps.EngineRefresh != nil:
		return deps.EngineRefresh
	case deps.GraphRefresh != nil:
		return counterRequester{deps.GraphRefresh}
	}
	return nil
}

// counterRequester requests refreshes for engines in other processes.
type counterRequester struct{ c GraphRefreshCounter }

func (q counterRequester) Request(ctx context.Context) error {
	if _, err := q.c.RequestRefresh(ctx); err != nil {
		return fmt.Errorf("graph refresh request: %w", err)
	}
	return nil
}

func (q counterRequester) RequestPartial(ctx context.Context) error {
	if err := q.c.RequestPartialRefresh(ctx); err != nil {
		return fmt.Errorf("graph refresh request: %w", err)
	}
	return nil
}

// trackedEngineRefresh returns nil, not a typed nil, without a refresher.
func trackedEngineRefresh(r *EngineRefresher) TrackedEngineRefresh {
	if r == nil {
		return nil
	}
	return r
}
