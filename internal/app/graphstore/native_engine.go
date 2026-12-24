package graphstore

// native_engine.go — the native engine (ADR 101) as a GraphEngine: a
// graphmem store holding the graph, internal/graphnative executing Cypher
// over it, behind separate internal and caller-Cypher read lanes with
// per-query timeouts and classified errors.

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/internal/graphmem"
	"github.com/vulngraph/vulngraph/internal/graphnative"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Open opens graphstore on the native graph engine (ADR 101). memoryMB
// sizes the result cap and the two lanes' query memory pools, and is the
// headroom a replacement graph is checked against on a cold start only:
// once a graph is live, the check uses its measured size
// (service_capacity.go). poolSize is the internal read lane (0 = 8 slots);
// snapshotPath is the PVC snapshot for warm restarts, empty to disable
// snapshots.
func Open(memoryMB, poolSize int, snapshotPath string) (*Service, error) {
	if memoryMB <= 0 {
		memoryMB = 256
	}
	svc, err := newService(nativeFactory(memoryMB, poolSize), int64(memoryMB)<<20, snapshotPath)
	if err != nil {
		return nil, fmt.Errorf("graphstore.Open: %w", err)
	}
	return svc, nil
}

// nativeCatalogDefs is the DDL parsed for the executor once: the tables, their
// table ids and columns are fixed by schemaDDL.
var nativeCatalogDefs = sync.OnceValues(func() ([]graphnative.TableDef, error) { return parseSchemaDDL(schemaDDL) })

// nativeFactory opens fresh native engines.
func nativeFactory(bufferMB, poolSize int) EngineFactory {
	return func() (GraphEngine, error) {
		return openNative(bufferMB, poolSize)
	}
}

// defaultPoolSize is the number of concurrent internal reads when the pool
// size is not set: enough headroom above the enrich worker count that
// simultaneous cache misses across workers don't wait for a slot.
const defaultPoolSize = 8

// cypherPoolSize is the number of slots reserved for caller-supplied Cypher
// (API, NL→Cypher, MCP, saved queries, chat), apart from the internal reads
// so a burst of slow user queries exhausts only its own slots, and small so
// at most this many user queries hold the swap lock's read side at once.
const cypherPoolSize = 2

// nativeCellBytes approximates the memory one held result value costs, so
// a result is capped where the graph engine's buffer pool would have filled.
const nativeCellBytes = 64

func openNative(bufferMB, poolSize int) (*nativeEngine, error) {
	if poolSize <= 0 {
		poolSize = defaultPoolSize
	}
	defs, err := nativeCatalogDefs()
	if err != nil {
		return nil, fmt.Errorf("openNative: schema: %w", err)
	}
	// _SchemaMeta is the one row applySchema writes on every fresh graph engine
	// database; an unlabelled MATCH (n) finds it there, so it does here.
	cat, err := graphnative.NewCatalog(defs, []graphnative.MetaNode{{Table: "_SchemaMeta", Values: map[string]string{
		"id": "schema", "version": SchemaVersion, "built_at": time.Now().UTC().Format(time.RFC3339),
	}}})
	if err != nil {
		return nil, fmt.Errorf("openNative: %w", err)
	}
	e := &nativeEngine{
		cat:         cat,
		readSlots:   make(chan struct{}, poolSize),
		cypherSlots: make(chan struct{}, cypherPoolSize),
		maxCells:    bufferMB << 20 / nativeCellBytes,
		pool:        graphnative.NewMemPool(int64(bufferMB) << 20 / 2),
		cypherPool:  graphnative.NewMemPool(int64(bufferMB) << 20 / 2),
	}
	empty, err := graphmem.NewBuilder().Build()
	if err != nil {
		return nil, fmt.Errorf("openNative: %w", err)
	}
	if _, err := e.store.Publish(empty); err != nil {
		return nil, fmt.Errorf("openNative: %w", err)
	}
	return e, nil
}

// nativeEngine is one native graph generation.
type nativeEngine struct {
	cat          *graphnative.Catalog
	store        graphmem.Store
	readSlots    chan struct{}
	cypherSlots  chan struct{}
	poolBusyHits atomic.Int64
	queryCount   atomic.Int64
	maxCells     int
	// pool is the working memory the internal lane's queries share, as the
	// graph engine's connections share its buffer pool; cypherPool is the
	// caller-Cypher lane's. Each is half the engine's memory, so a user
	// query that fills its pool cannot fail an internal read.
	pool       *graphnative.MemPool
	cypherPool *graphnative.MemPool
	loaded     atomic.Bool
	plans      sync.Map // planKey -> *graphnative.Plan
	planCount  atomic.Int64
	planBytes  atomic.Int64 // the cached plans' planCost, summed
	// visible holds what reads limited to an agent's accounts may see.
	visible visibilityCache
}

const (
	// maxCachedPlans and maxCachedPlanBytes bound the plan cache by count
	// and by estimated size; past either the cache is emptied.
	maxCachedPlans     = 1024
	maxCachedPlanBytes = 64 << 20
	// maxCachedQueryBytes and maxCachedPlanSlots keep long query texts and
	// wide plans, which only callers write, out of the cache.
	maxCachedQueryBytes = 4096
	maxCachedPlanSlots  = 1000
	// planSlotBytes and planQueryByteCost estimate a plan's retained size:
	// measured, a slot (WITH * items) retains about 410-700 bytes and a byte
	// of query text up to about 310 (a 4 KB chain of + holds 1.3 MB).
	planSlotBytes     = 512
	planQueryByteCost = 320
)

// planCost estimates the bytes a cached plan and its key retain.
func planCost(key string, p *graphnative.Plan) int64 {
	return int64(p.Slots())*planSlotBytes + int64(len(key))*planQueryByteCost
}

func (e *nativeEngine) Read(ctx context.Context, timeout time.Duration, fn func(GraphQuerier) error) error {
	return e.runBounded(ctx, e.readSlots, e.pool, timeout, graphnative.DefaultMaxPathDepth, fn)
}

func (e *nativeEngine) ReadCypher(ctx context.Context, timeout time.Duration, fn func(GraphQuerier) error) error {
	return e.runBounded(ctx, e.cypherSlots, e.cypherPool, timeout, cypherMaxPathDepth, fn)
}

// runBounded is engine_pool.go's runBounded: wait for a slot (giving up when
// ctx is done), bound the queries by timeout or ctx's earlier deadline, and
// stop them when ctx is cancelled.
func (e *nativeEngine) runBounded(ctx context.Context, slots chan struct{}, pool *graphnative.MemPool, timeout time.Duration, depth int, fn func(GraphQuerier) error) (err error) {
	waitStart := time.Now()
	select {
	case slots <- struct{}{}:
	case <-ctx.Done():
		e.poolBusyHits.Add(1)
		return fmt.Errorf("native: waiting for a read slot: %w", ctx.Err())
	}
	defer func() {
		e.queryCount.Add(1)
		<-slots
	}()
	if waitElapsed := time.Since(waitStart); waitElapsed > 20*time.Millisecond {
		log.FromContext(ctx).Warn().
			Dur("pool_wait", waitElapsed).
			Int64("pool_busy_total", e.poolBusyHits.Load()).
			Msg("native: read pool contention")
	}
	if d, ok := ctx.Deadline(); ok && time.Until(d) < timeout {
		timeout = time.Until(d)
	}
	if timeout <= 0 {
		return fmt.Errorf("native: no time left for the query: %w", context.DeadlineExceeded)
	}
	q := &nativeQuerier{e: e, snap: e.store.Current(), ctx: ctx, pool: pool, timeout: max(timeout, time.Millisecond), depth: depth}
	err = fn(q)
	q.closeRows()
	if ctx.Err() != nil {
		// As runInterruptible: a query the context stopped is not trusted.
		if err == nil {
			err = errors.New("native: query interrupted")
		}
		err = fmt.Errorf("%w: %w", err, ctx.Err())
	}
	return err
}

func (e *nativeEngine) TryRead(ctx context.Context, timeout time.Duration, fn func(GraphQuerier) error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("native: try read: %w", err)
	}
	select {
	case e.readSlots <- struct{}{}:
	default:
		e.poolBusyHits.Add(1)
		return ErrPoolBusy
	}
	defer func() {
		e.queryCount.Add(1)
		<-e.readSlots
	}()
	q := &nativeQuerier{e: e, snap: e.store.Current(), ctx: ctx, pool: e.pool,
		timeout: max(timeout, time.Millisecond), depth: graphnative.DefaultMaxPathDepth}
	err := fn(q)
	q.closeRows()
	if ctx.Err() != nil {
		// As runBounded: a query the context stopped is not trusted.
		if err == nil {
			err = errors.New("native: query interrupted")
		}
		err = fmt.Errorf("%w: %w", err, ctx.Err())
	}
	return err
}

func (e *nativeEngine) Load() (GraphLoader, error) {
	if !e.loaded.CompareAndSwap(false, true) {
		return nil, errors.New("native engine: already loaded")
	}
	return &nativeLoader{e: e, b: graphmem.NewBuilder(), dataClass: map[string]bool{}}, nil
}

func (e *nativeEngine) Writer() (NodeColumnWriter, error) { return nativeWriter{e}, nil }

func (e *nativeEngine) Stats() EngineStats {
	return EngineStats{PoolBusyHits: e.poolBusyHits.Load(), Queries: e.queryCount.Load()}
}

func (e *nativeEngine) Close() {}

// plan compiles a query once per text, path cap and parameter types. A
// compile is bounded by ctx, as the run is.
func (e *nativeEngine) plan(ctx context.Context, cypher string, depth int, params map[string]any) (*graphnative.Plan, error) {
	key := planKey(cypher, depth, params)
	if p, ok := e.plans.Load(key); ok {
		return p.(*graphnative.Plan), nil
	}
	p, err := graphnative.Compile(ctx, e.cat, cypher, graphnative.Options{MaxPathDepth: depth, Params: params})
	if err != nil {
		return nil, fmt.Errorf("compile: %w", err)
	}
	if len(cypher) > maxCachedQueryBytes || p.Slots() > maxCachedPlanSlots {
		return p, nil
	}
	cost := planCost(key, p)
	if e.planCount.Add(1) > maxCachedPlans || e.planBytes.Add(cost) > maxCachedPlanBytes {
		e.plans.Clear()
		e.planCount.Store(1)
		e.planBytes.Store(cost)
	}
	e.plans.Store(key, p)
	return p, nil
}

func planKey(cypher string, depth int, params map[string]any) string {
	names := make([]string, 0, len(params))
	for k := range params {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	fmt.Fprintf(&b, "%d\x00%s", depth, cypher)
	for _, n := range names {
		v := params[n]
		elem := ""
		if l, ok := v.([]any); ok {
			// The binder types a list by its first non-NULL element.
			for _, x := range l {
				if x != nil {
					elem = fmt.Sprintf("%T", x)
					break
				}
			}
		}
		fmt.Fprintf(&b, "\x00%s:%T:%s", n, v, elem)
	}
	return b.String()
}

// nativeQuerier runs queries on one snapshot, inside one Read. Each query
// gets the full timeout, bounded by ctx's deadline, as the graph engine sets its
// timeout per query (engine_pool.go).
type nativeQuerier struct {
	e       *nativeEngine
	snap    *graphmem.Snapshot
	ctx     context.Context
	pool    *graphnative.MemPool
	timeout time.Duration
	depth   int
	// results hold the pool until converted or closed; the Read closes
	// whatever its callback left open.
	results []*graphnative.Rows
}

// opened tracks rows the Read closes, and wraps them.
func (q *nativeQuerier) opened(rows *graphnative.Rows) *nativeRows {
	q.results = append(q.results, rows)
	return &nativeRows{rows: rows}
}

func (q *nativeQuerier) closeRows() {
	for _, rows := range q.results {
		rows.Close()
	}
}

// compile plans a query within the deadline its run gets: one query's
// compile and run share its timeout.
func (q *nativeQuerier) compile(cypher string, params map[string]any, deadline time.Time) (*graphnative.Plan, error) {
	ctx, cancel := context.WithDeadline(q.ctx, deadline)
	defer cancel()
	return q.e.plan(ctx, cypher, q.depth, params)
}

// runOptions bound one query: its deadline, result cap and memory pool.
func (q *nativeQuerier) runOptions() graphnative.RunOptions {
	deadline := time.Now().Add(q.timeout)
	if d, ok := q.ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	return graphnative.RunOptions{Deadline: deadline, MaxCells: q.e.maxCells, Pool: q.pool, Visible: q.e.visible.visibility(q.ctx, q.snap)}
}

// Query runs trusted graphstore Cypher; errors are the engine's own.
func (q *nativeQuerier) Query(cypher string, params map[string]any) (ResultRows, error) {
	opts := q.runOptions()
	p, err := q.compile(cypher, params, opts.Deadline)
	if err != nil {
		return nil, err
	}
	rows, err := p.Run(q.ctx, q.snap, params, opts)
	if err != nil {
		return nil, fmt.Errorf("run: %w", err)
	}
	return q.opened(rows), nil
}

// QueryUntrusted runs caller-supplied Cypher, read-only by construction:
// internal/cypher has no write grammar.
func (q *nativeQuerier) QueryUntrusted(cypher string, budget ResultBudget) (ResultRows, error) {
	opts := q.runOptions()
	p, err := q.compile(cypher, nil, opts.Deadline)
	if err != nil {
		return nil, classifyNativeError(err)
	}
	rows, err := p.Run(q.ctx, q.snap, nil, opts)
	if err != nil {
		return nil, classifyNativeError(err)
	}
	rows.SetBudget(&graphnative.Budget{
		Bytes: budget.Bytes, Values: budget.Values, MaxCellBytes: budget.MaxCellBytes,
		MaxCollectionItems: budget.MaxCollectionItems, MaxDepth: budget.MaxDepth,
	})
	return q.opened(rows), nil
}

// NodeKey resolves an ElementID on the snapshot its result was read from.
func (q *nativeQuerier) NodeKey(id explore.ElementID) (string, bool) {
	return q.e.cat.NodeKey(q.snap, id)
}

// classifyNativeError maps the executor's classes to the explore sentinels.
func classifyNativeError(err error) error {
	var ne *graphnative.Error
	if !errors.As(err, &ne) {
		return err
	}
	switch ne.Class {
	case graphnative.ClassRejected:
		return &explore.QueryRejection{Reason: ne.Message}
	case graphnative.ClassReadOnly:
		return fmt.Errorf("%w: %w", ErrReadOnly, &explore.QueryRejection{Reason: ne.Message})
	case graphnative.ClassInterrupted:
		return fmt.Errorf("%w: %s", explore.ErrQueryTimeout, ne.Message)
	case graphnative.ClassResourceLimit:
		return &explore.QueryResourceLimit{Reason: ne.Message}
	}
	return errors.New(ne.Message)
}

// nativeRows is ResultRows over a computed native result.
type nativeRows struct{ rows *graphnative.Rows }

func (r *nativeRows) Columns() []string { return r.rows.Columns() }
func (r *nativeRows) HasNext() bool     { return r.rows.HasNext() }
func (r *nativeRows) Close()            { r.rows.Close() }

func (r *nativeRows) Next() ([]any, error) {
	vals, err := r.rows.Next()
	if errors.Is(err, graphnative.ErrResultLimit) {
		return nil, ErrResultLimit
	}
	if err != nil {
		return nil, fmt.Errorf("next row: %w", err)
	}
	return vals, nil
}

// ErrScopeUnsupported refuses a read limited to some accounts
// (estatescope) on a path that cannot honour the limit, rather than
// answering from the whole estate.
var ErrScopeUnsupported = errors.New("graphstore: this read cannot be limited to an agent's accounts")

// scopeSharedLabels hold reference data that belongs to no account: the
// fixed data-classification sentinels. A scoped read sees them whole. Every
// other label without an account_id is hidden from a scoped read, as nothing
// ties its nodes to an account: Repo, Group, DNSZone, and Package, whose
// nodes exist because some asset runs them, so listing them would list the
// software of accounts the reader cannot see.
var scopeSharedLabels = map[string]bool{
	graphschema.NodeDataClass: true,
}

// maxCachedVisibilities bounds the visibility cache; past it the cache is
// emptied. A visibility costs a bit per node of the labels it filters.
const maxCachedVisibilities = 32

// visibilityCache holds the visibilities built for the current snapshot, one
// per scope. A new snapshot empties it.
type visibilityCache struct {
	mu    sync.Mutex
	snap  *graphmem.Snapshot
	byKey map[string]*graphnative.Visibility
}

// visibility returns what a read limited to ctx's scope may see of snap, or
// nil when ctx is not limited.
func (c *visibilityCache) visibility(ctx context.Context, snap *graphmem.Snapshot) *graphnative.Visibility {
	scope, ok := estatescope.From(ctx)
	if !ok {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.snap != snap || len(c.byKey) >= maxCachedVisibilities {
		c.snap, c.byKey = snap, map[string]*graphnative.Visibility{}
	}
	key := scope.Key()
	if v, ok := c.byKey[key]; ok {
		return v
	}
	v := scopeVisibility(snap, scope)
	c.byKey[key] = v
	return v
}

// scopeVisibility shows the nodes of the scope's accounts, the shared labels
// and the internet sentinel, and hides the rest.
func scopeVisibility(snap *graphmem.Snapshot, scope estatescope.Scope) *graphnative.Visibility {
	v := graphnative.NewVisibility()
	for l := range graphmem.LabelCount() {
		label := graphmem.LabelID(l)
		if scopeSharedLabels[label.Name()] {
			v.ShowLabel(label)
			continue
		}
		col, ok := label.Prop("account_id")
		if !ok {
			continue
		}
		rows := snap.NodeCount(label)
		for n := range snap.LabelScan(label) {
			if a := snap.NodeProp(n, col); a.Kind == graphmem.KindString && scope.Has(a.S) {
				v.Show(n, rows)
			}
		}
	}
	if asset, ok := graphmem.LabelByName(graphschema.NodeAsset); ok {
		if n, ok := snap.Lookup(asset, InternetNodeID); ok {
			v.Show(n, snap.NodeCount(asset))
		}
	}
	return v
}
