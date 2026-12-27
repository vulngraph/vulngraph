package graphstore

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// AssetSource provides all assets for the bulk sync.
//
// ListAll takes the metadata projection rather than deciding it: graphstore is the
// only thing that knows which keys the loader reads, and SyncMetadataKeys is where
// that knowledge is declared. Passing the set at the call site keeps the asset domain
// ignorant of the graph schema while still avoiding a large volume of metadata JSON
// the loader never looks at (see SyncMetadataKeys).
type AssetSource interface {
	ListAll(ctx context.Context, proj asset.SyncProjection) (asset.AssetSyncResult, error)
}

// EdgeSource provides all edges for the bulk sync, with truncation accounting
// so the graph build can degrade internet_hops to ReachUnknown (fail-open)
// instead of asserting ReachNone off an incomplete edge set.
//
// VerifyDepartedAssets checks missing endpoints against inventory and
// authoritative deletion records. Reads are batched, never per edge.
type EdgeSource interface {
	AllEdges(ctx context.Context, proj asset.SyncProjection) (asset.EdgeSyncResult, error)
	VerifyDepartedAssets(ctx context.Context, ids []string) (map[string]bool, error)
}

// NodeSignals is the per-asset security context projected onto the Asset node so
// Cypher can filter on it directly (e.g. WHERE n.has_kev AND n.exploitable).
// Exposed and InternetHops are derived from graph topology at sync time;
// ToxicCombo joins that topology to the rollup (toxic_combo.go); the rest come
// from the finding rollup (SignalSource).
type NodeSignals struct {
	Exposed      bool
	HasKEV       bool
	Exploitable  bool
	ToxicCombo   bool
	MaxScore     int
	PrivescCount int
	// InternetHops encodes reachability as a 4-state int so "unknown" is never
	// confused with "unreachable" (which would falsely demote un-readable nodes) nor
	// with "direct" (which would falsely promote not-found ones):
	//   ReachUnknown(-2) node not found / couldn't determine — fail-open, no signal
	//   ReachNone(-1)    definitively NOT reachable from the internet
	//   0                directly internet-exposed
	//   1–3              transitively reachable via an attacker-movement path
	// Topology-derived at rebuild (graphstore reach.go); the must-fix reachability
	// source reads it.
	InternetHops int
	// ReachUnknownReason says, beside InternetHops ReachUnknown, why the
	// build could not measure the node's reach (reach.go reachWhy*). Empty
	// for a measured answer, and for a graph read that does not know why.
	ReachUnknownReason string
	// CveID is the check_id of the highest-scoring supply-chain CVE finding on
	// this resource (e.g. "CVE-2023-44487"). Empty for non-package nodes.
	CveID string
	// EPSSScore is the 30-day exploit-probability (0–1) for CveID, sourced from
	// the EPSS catalog at graph-sync time. Zero when CveID is empty or unknown.
	EPSSScore float64
}

// Reachability sentinels for NodeSignals.InternetHops (see the field doc).
// The constructor and helpers live in reach.go.
const (
	ReachUnknown = explore.ReachUnknown // node not found / couldn't determine
	ReachNone    = explore.ReachNone    // definitively not reachable from the internet

	maxReachHops = maxReachDepth // largest valid transitive hop count (see reach.go)
)

// SignalSource supplies the finding-derived signal rollup keyed by resource id.
// Nil disables projection (nodes keep zero-valued signal props). The worker
// adapts finding.Service to this interface, so graphstore needn't import finding.
type SignalSource interface {
	SignalsByResource(ctx context.Context) (map[string]NodeSignals, error)
}

// Service manages the graph engine's lifecycle: sync, and query execution.
//
// The live graph is held behind mu so SyncFromSources can build a replacement
// in-memory database off to the side and swap it in atomically. Readers take
// mu.RLock only to pick up the live engine (via withRead), then compile and
// run without it: a slow query never holds back a writer or a swap. A reader
// still running on an engine that was swapped out finishes on it, which the
// engine allows (GraphEngine.Close), so no reader observes a half-built graph.
type Service struct {
	capacity WorkCapacity
	// capacityElsewhere: this process admits no worker work (an engine task),
	// so its capacity says nothing about the lanes (WithCapacityElsewhere).
	capacityElsewhere bool
	// refreshInterval is the correlate cadence the build time advances at;
	// zero when the owner never said, and GraphHealth then reports none.
	refreshInterval atomic.Int64 // a time.Duration
	// Serializes graph mutations while allowing readers during source loads and
	// delta calculation. Baselines belong to the graph published by this writer.
	writerMu         sync.Mutex
	lastSignals      map[string]NodeSignals
	signalsDirty     bool
	lastSignalRows   atomic.Int64
	lastSignalLockNS atomic.Int64
	// signalRowLimitOverride lowers signalRefreshMaxRows in tests; zero in production.
	signalRowLimitOverride int
	packageInventory       explore.Repo
	packageNames           PackageNameReader
	packageSeeds           atomic.Pointer[packageSeedSet]
	mu                     sync.RWMutex
	db                     GraphEngine
	newEngine              EngineFactory  // opens every replacement graph
	replacementBytes       int64          // cold-start headroom for a replacement engine: nothing published to measure
	snapshotPath           string         // GRAPH_SNAPSHOT_PATH; empty = snapshots disabled
	snapshotMirror         SnapshotMirror // GRAPH_SNAPSHOT_S3_BUCKET; nil = the local file only
	refusals               refusalStore   // the pending fidelity refusal across restarts; nil = memory only
	synced                 atomic.Bool    // true once the first full sync has completed
	// lastLoadVersion and lastLoadAt describe the last successful read of the
	// whole load set, whichever path it then took: the load-set marker version
	// read BEFORE that read, and when it finished. See SyncIfLoadSetChanged.
	// signalGen counts changes to the node signals readers are served. See
	// SignalGeneration.
	signalGen atomic.Uint64
	// delta names the resources whose served signals changed. See
	// TakeSignalDelta.
	delta           signalDelta
	lastLoadVersion atomic.Uint64
	lastLoadAt      atomic.Int64
	nodeCount       atomic.Int64 // asset count in the live graph; 0 = empty/never-built
	emptyConfirmed  atomic.Bool  // two consecutive sweeps built the same empty graph: an empty estate, not a blip
	lastBuiltAt     atomic.Int64 // unix-nanos of the last successful build (sync or snapshot)
	// syncReadAt is when the last successful SyncIfLoadSetChanged read the
	// load-set marker (unix nanos, the marker store's clock; 0 when that read
	// failed): every write that completed before it is in the graph that sync
	// left. See SyncReadAt.
	syncReadAt    atomic.Int64
	reachComplete atomic.Bool // last build fetched every reach edge type and all assets untruncated (obs gauge)
	// reachUntil is when the exposure sweep behind the served graph leaves the
	// edge freshness window (unix-nanos; 0 = no sweep stood behind it). Past
	// it, a node the build measured as not reached is served as unknown
	// (servedReach). See reachClaimUntil.
	reachUntil atomic.Int64
	// edgeFetchComplete is the completeness signal — every synced edge tier fetched
	// in full — which reachComplete must not be mistaken for. See
	// asset.EdgeSyncResult.FetchComplete.
	edgeFetchComplete atomic.Bool
	// assetFetchComplete is the asset half: the last build's asset load did not
	// hit the sync row cap (asset.AssetSyncResult.Truncated).
	assetFetchComplete atomic.Bool
	// fidelity is the publish gate's memory — the last published shape, the last
	// refusal and the counters. See fidelity.go.
	fidelity        fidelityState
	identityZeroHop atomic.Int64 // INV-1: identity exposed_to_internet seeds dropped last build (obs gauge; must be 0)
	truncatedTypes  atomic.Value // []string: edge types whose last fetch hit a cap (obs gauge)
	lastLoadStats   atomic.Value // copyStats of the last build (obs gauges: loaded/dropped)
	// prevLoadStats is lastLoadStats from ONE build ago, moved there by
	// storeLoadStats before the new value overwrites it. Its only reader is
	// EdgeTypeParity's step-change check (copyStats.expiredShareStepChanges) — a
	// step is only meaningful build-over-build, and a snapshot boot or a
	// signal-only refresh (LoadFromSnapshot, refreshScores) never calls
	// storeLoadStats at all, so this only ever advances on a real loadGraph.
	prevLoadStats atomic.Value // copyStats, one build behind lastLoadStats
	// lastDigest fingerprints the load set of the last successful build. It is the
	// change signal that decides full rebuild vs signal-only refresh vs no-op
	// (see loadDigest). It is only computed on a sync that reads the load set;
	// SyncIfLoadSetChanged decides, from the load-set marker, whether to read it
	// at all. Stored only AFTER a successful graph swap, so a failed rebuild
	// retries rather than latching a digest it never actually loaded.
	lastDigest atomic.Pointer[loadDigest]
	// lastScores stashes the post-BFS risk score the live graph holds per node
	// (bfsScoreLabels only), so refreshScores can diff-and-write just the changed
	// rows instead of rewriting every node or reading the graph back. Replaced
	// wholesale after every build (full, snapshot, or score refresh) — like the
	// graph it mirrors, it is a disposable projection of ClickHouse.
	lastScores atomic.Pointer[map[string]uint8]
	// lastSyncPath records which path the last sync took ("full"|"signals"|"noop"),
	// so the skip ratio is observable — ObserveRebuild must fire on every path, not
	// only the full rebuild.
	lastSyncPath atomic.Value // string
	syncRecorder SyncRecorder // nil = sync-path metrics disabled

	// nodeSignalsCache deduplicates NodeSignals the graph engine queries within one enrichment
	// cycle. Each finding in EnrichWorker calls NodeSignals for the same resourceID
	// up to 3× (fingerprint PrivescBucket + AttackPaths + ToxicCombo). The cache
	// turns those 3 serialised mutex-protected the graph engine queries into 1.
	// Cleared atomically when SyncFromSources swaps in a new graph — stale signals
	// from the previous graph must not pollute the next enrichment sweep.
	nodeSignalsCache sync.Map // map[string]NodeSignals

	// lastOverlay holds the reach overlay (exposure set + internet-hop map) from the
	// most recent topology build. SignalsByResource does not carry InternetHops, so
	// the signal-rollup struct defaults it to 0 — the "internet seed" value, not
	// "unknown" — and toxic_combo joins the topology too (a reachable workload's
	// runs-as identities, toxic_combo.go), so a signal-only refresh (no edges) can't
	// recompute either. The pre-warm
	// overlays both from this stash instead of trusting the raw rollup's zero values.
	lastHopsMu    sync.RWMutex
	lastOverlay   reachOverlay
	lastReachDone bool
	// lastNodeIDs is every node id loaded into the graph engine by the most recent topology
	// build, taken from the asset slice after filterEngineAssets so it matches what
	// loadGraph actually inserted. A signal-only refresh rebuilds no topology of
	// its own, so prewarmSignalCache reuses this list to pre-warm nodeSignalsCache
	// for every loaded node, not only the finding-bearing ones sigByResource carries.
	lastNodeIDs []string

	// blastAdj is the retained, LoadedRels()-scoped Go adjacency
	// engineBlastProvider.BlastRadius (cmd/graph/engine_blast.go) walks instead of
	// querying the graph engine — see blast_adjacency.go. Replaced wholesale (never mutated)
	// by buildBlastAdjacency on every successful topology build
	// (LoadFromSnapshot or SyncFromSources' full-rebuild path); nil until the
	// first one completes, and never reset on a
	// build that reuses the existing topology (signals-only refresh / no-op),
	// because the adjacency it would rebuild is identical.
	blastAdj atomic.Pointer[blastAdjacency]

	// nodeTableRows is the served graph's per-node-table row count, swapped in
	// with the graph under mu (node_table_stats.go). Nil until a build is
	// published.
	nodeTableRows atomic.Pointer[map[string]int64]
	// liveSize is the served graph's measured size and the source rows it was
	// built from, swapped in with the graph (service_capacity.go). Nil until a
	// build is published.
	liveSize atomic.Pointer[graphSize]
}

// Ready reports whether the graph is queryable: the initial sync completed AND
// the live graph holds at least one node, or has been confirmed empty. The
// node-count guard matters because a build can "succeed" with an empty result
// (e.g. a transient ClickHouse blip returns zero rows) — without it the
// readiness probe would pass and serve would route Cypher to an empty graph,
// returning wrong/empty answers behind the LB. A fresh install really is empty,
// so an empty graph becomes ready once a second sweep reproduces it (see
// emptyConfirmed). The count is recorded at swap time (the only moment the
// graph changes), so no per-probe query is needed and the check never adds
// The graph engine pool pressure.
func (s *Service) Ready() bool {
	return s.synced.Load() && (s.nodeCount.Load() > 0 || s.emptyConfirmed.Load())
}

// NodeCount returns the asset count of the live graph (0 when empty/never-built).
// Exposed for the health/status endpoint and observability.
func (s *Service) NodeCount() int64 { return s.nodeCount.Load() }

// EdgeSyncHealth reports the edge-fetch completeness of the last build: whether
// every attacker-movement edge type was fetched untruncated, and which edge
// types hit a row cap. Feeds the obs graph gauges (reach_complete, edge_cap_hit).
func (s *Service) EdgeSyncHealth() (reachComplete bool, truncatedTypes []string) {
	if v, ok := s.truncatedTypes.Load().([]string); ok {
		truncatedTypes = v
	}
	return s.reachComplete.Load() && s.reachClaimed(time.Now()), truncatedTypes
}

func (s *Service) storeLoadStats(ctx context.Context, st copyStats) {
	if old, ok := s.lastLoadStats.Load().(copyStats); ok {
		s.prevLoadStats.Store(old)
		if stepped := st.expiredShareStepChanges(old); len(stepped) > 0 {
			// Warn, not Info: a step this size in an edge type's expired share is
			// the shape a load-set regression, a verification-query defect, or an
			// upstream collector losing its high-water mark would all produce —
			// see graphschema.EdgeType.ExpiredShareStepBudget. It can also be
			// genuine operational churn (a rolling deploy, a node pool upgrade);
			// this log line and the paired alert exist so a human looks, not so
			// the platform decides on its own which one happened.
			log.FromContext(ctx).Warn().Interface("edge_types_expired_share_step_change", stepped).
				Msg("graphstore: an edge type's endpoint_expired share of fetched rows moved by more than its declared step budget since the previous build — internal/graphschema.EdgeType.ExpiredShareStepBudget")
		}
	}
	s.lastLoadStats.Store(st)
}

// EdgeLoadStats reports the last build's edge accounting: rows loaded into the graph engine
// and rows dropped at each gate (rel not loaded / endpoint node missing).
func (s *Service) EdgeLoadStats() (loaded, droppedNotLoaded, droppedEndpoint int64) {
	st, ok := s.lastLoadStats.Load().(copyStats)
	if !ok {
		return 0, 0, 0
	}
	return int64(st.edgesLoaded), int64(st.droppedNotLoaded), int64(st.droppedEndpointMiss)
}

// LastBuiltAt returns the wall-clock time of the last successful build, or the
// zero time if the graph has never been built. Used for staleness observability.
// SyncReadAt is when the last successful sync read the load-set marker, on
// the marker store's (the database's) clock, so a write stamped on that clock
// before it is in the served graph; zero before the first and after a sync
// whose marker read failed. It is after the sync's admission wait, which a
// job's own start is not.
func (s *Service) SyncReadAt() time.Time {
	ns := s.syncReadAt.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// unixNanos is t in unix nanoseconds, 0 for the zero time.
func unixNanos(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func (s *Service) LastBuiltAt() time.Time {
	ns := s.lastBuiltAt.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// GraphHealth implements explore.NodeStatsProvider from the state recorded at
// swap time, so reading it never queries the graph engine. ctx is unused: the method
// matches the worker RPC, which needs one.
func (s *Service) GraphHealth(_ context.Context) (explore.GraphHealth, error) {
	return explore.GraphHealth{Ready: s.Ready(), NodeCount: s.NodeCount(), LastBuiltAt: s.LastBuiltAt(),
		RefreshInterval: time.Duration(s.refreshInterval.Load()), WorkerCapacity: s.workerCapacity()}, nil
}

// newService opens the first, empty graph engine through newEngine.
// replacementBytes is the memory each replacement engine is checked against
// (WorkCapacity.CheckHeadroom) before it opens. snapshotPath is the
// GRAPH_SNAPSHOT_PATH for PVC-backed fast restarts; empty disables snapshots.
func newService(newEngine EngineFactory, replacementBytes int64, snapshotPath string) (*Service, error) {
	db, err := newEngine()
	if err != nil {
		return nil, err
	}
	return &Service{newEngine: newEngine, replacementBytes: replacementBytes, snapshotPath: snapshotPath, db: db}, nil
}

func (s *Service) Close() {
	s.mu.Lock()
	old := s.db
	s.db = nil
	s.mu.Unlock()
	if old != nil {
		old.Close()
	}
}

// engine is the live graph engine, read under the swap lock, which is not
// held while the caller queries it.
func (s *Service) engine() (GraphEngine, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return nil, ErrEngineUnavailable
	}
	return s.db, nil
}

// withRead runs fn against the live graph's read lane. Returns
// ErrEngineUnavailable if the graph is not open. The swap lock is held only
// to pick up the engine, so neither compiling nor running a query can block
// a writer or a swap. The pool wait honours ctx and the query is interrupted
// after timeout or on ctx cancellation.
func (s *Service) withRead(ctx context.Context, timeout time.Duration, fn func(GraphQuerier) error) error {
	db, err := s.engine()
	if err != nil {
		return err
	}
	return db.Read(ctx, timeout, fn)
}

// withCypher is withRead for caller-supplied Cypher: it runs on the dedicated
// cypherPool so user queries cannot starve internal reads.
func (s *Service) withCypher(ctx context.Context, fn func(GraphQuerier) error) error {
	db, err := s.engine()
	if err != nil {
		return err
	}
	return db.ReadCypher(ctx, defaultQueryTimeout, fn)
}

// withTryRead is the non-blocking variant: returns ErrPoolBusy immediately
// if every read slot is in use. Used by blast-radius walks in the
// respond agent to fall back to ClickHouse instead of waiting minutes.
func (s *Service) withTryRead(ctx context.Context, fn func(GraphQuerier) error) error {
	db, err := s.engine()
	if err != nil {
		return err
	}
	return db.TryRead(ctx, defaultQueryTimeout, fn)
}
