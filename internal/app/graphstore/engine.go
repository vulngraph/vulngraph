package graphstore

// engine.go — the seam between graphstore and the graph engine that holds a
// built graph. Everything graphstore does to an engine goes through these
// interfaces, in engine-neutral types; the native engine implementation lives
// in native_engine.go and native_load.go (TestOnlyTheAdapterImportsTheEngine).

import (
	"context"
	"errors"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// cypherMaxPathDepth caps variable-length paths in caller-supplied Cypher. An
// engine enforces it on its ReadCypher lane: a deeper upper bound is a
// rejection and an unbounded [*] stops at it. Without the cap one dense
// [*1..20] fills the engine's working memory and fails every concurrent query.
const cypherMaxPathDepth = 6

// ErrPoolBusy is returned by GraphEngine.TryRead when no read slot is free.
// Callers that can fall back to ClickHouse should check for it.
var ErrPoolBusy = errors.New("graphstore: connection pool busy")

// ErrResultLimit means a caller-supplied query's rows did not fit the
// ResultBudget. execCypher reports it as truncation, never as an error.
var ErrResultLimit = errors.New("graphstore: result conversion budget exceeded")

// EngineFactory opens a fresh, empty graph engine with the current schema.
// The Service calls it once at Open and again for every replacement graph.
type EngineFactory func() (GraphEngine, error)

// GraphEngine is one graph generation: built once through Load, then read
// concurrently and refreshed in place through Writer until it is replaced and
// closed. The Service serialises Load and Writer, and holds its swap lock for
// writing while a Writer is open, so readers never run alongside a write.
type GraphEngine interface {
	// Read runs fn on the internal read lane. Waiting for a slot gives up when
	// ctx is done; the queries fn runs are bounded by timeout (or ctx's earlier
	// deadline) and interrupted when ctx is cancelled.
	Read(ctx context.Context, timeout time.Duration, fn func(GraphQuerier) error) error
	// ReadCypher is Read on the lane reserved for caller-supplied Cypher, so a
	// burst of slow user queries cannot starve internal reads. Variable-length
	// paths on it are capped at cypherMaxPathDepth.
	ReadCypher(ctx context.Context, timeout time.Duration, fn func(GraphQuerier) error) error
	// TryRead is Read without waiting: it returns ErrPoolBusy at once when no
	// internal read slot is free. ctx bounds and interrupts the queries as in Read.
	TryRead(ctx context.Context, timeout time.Duration, fn func(GraphQuerier) error) error
	// Load opens the loader for this engine's empty graph. It is called at most
	// once, before the engine is published.
	Load() (GraphLoader, error)
	// Writer opens an in-place writer over the published graph.
	Writer() (NodeColumnWriter, error)
	// Stats reports the engine's counters since it was opened.
	Stats() EngineStats
	// MemoryBytes approximates the loaded graph's heap footprint; 0 means
	// nothing is loaded (unknown), never an empty graph's size.
	MemoryBytes() int64
	// Close releases the engine. A reader that picked it up before it was
	// swapped out may still be running on it and must be able to finish:
	// the native engine's readers hold immutable snapshots, and its Close
	// frees nothing they use.
	Close()
}

// EngineStats are an engine's read counters, logged after each build.
type EngineStats struct {
	// PoolBusyHits counts reads that found no free slot: a TryRead refused, or
	// a Read whose ctx ended while it waited.
	PoolBusyHits int64
	// Queries counts the reads served.
	Queries int64
}

// GraphQuerier runs queries against one graph generation, inside a
// GraphEngine read.
type GraphQuerier interface {
	// Query runs a trusted query that graphstore built itself. params binds
	// $name placeholders; nil runs the text as is. Errors are the engine's own,
	// unclassified.
	Query(cypher string, params map[string]any) (ResultRows, error)
	// QueryUntrusted runs caller-supplied Cypher. It refuses, with an error
	// wrapping ErrReadOnly and an *explore.QueryRejection, any statement the
	// engine does not plan as read-only. A statement the engine refuses to plan
	// (unparseable, unknown label/property/function) is an
	// *explore.QueryRejection, and an interrupt wraps explore.ErrQueryTimeout;
	// any other error is an engine failure. Row values are converted within
	// budget, which is spent across every row: once it runs out, Next returns
	// ErrResultLimit.
	QueryUntrusted(cypher string, budget ResultBudget) (ResultRows, error)
	// NodeKey is the asset id of the node an ElementID from this read's
	// results names, false when it names no stored node.
	NodeKey(id explore.ElementID) (string, bool)
}

// ResultRows iterates one query's rows. Close must be called.
type ResultRows interface {
	// Columns are the result's column names, in RETURN order.
	Columns() []string
	HasNext() bool
	// Next reads the next row's values in Columns order. A failure to read the
	// row returns nil values and an error prefixed "next row: ". A failure to
	// convert one of its values returns the values read, with nil for the
	// failed ones, and an error prefixed "read row: ". Values are nil, bool,
	// the Go integer and float types, string, []byte, time and decimal values,
	// []any, map[string]any (a STRUCT), []explore.MapEntry (a MAP),
	// explore.ElementID, explore.NodeValue, explore.RelValue and
	// explore.PathValue — never an engine's own types.
	Next() ([]any, error)
	Close()
}

// ResultBudget bounds the conversion of one caller-supplied query's rows. It
// is consumed across all rows. Bytes counts conservatively, including JSON
// escaping and Go container overhead.
type ResultBudget struct {
	Bytes              int
	Values             int
	MaxCellBytes       int
	MaxCollectionItems int
	MaxDepth           int
}

// cypherResultBudget is the conversion budget for caller-supplied Cypher.
var cypherResultBudget = ResultBudget{
	Bytes: 4 << 20, Values: 65536, MaxCellBytes: 64 << 10,
	MaxCollectionItems: 4096, MaxDepth: 16,
}

// GraphLoader bulk-loads the load set into a fresh, empty engine. loadGraph
// calls it in this order: NodeRow for every node, CommitNodes once,
// SeedSentinels once, RelRow for every rel, Finish once. Close is always
// called, after Finish or after a failure.
type GraphLoader interface {
	// NodeRow adds one node. vals are in nodeCSVCols[label] order; they must
	// not be retained. Ids are unique across labels.
	NodeRow(label, id string, vals []any) error
	// CommitNodes stores every node added so far.
	CommitNodes() error
	// SeedSentinels creates the synthetic nodes rels point at (seedSentinels
	// in engine_unwind.go): the internet and wildcard-secret Asset nodes,
	// carrying the given scores and replacing the other columns of an asset
	// loaded under the same id, and the DataClass classification targets.
	SeedSentinels(internetScore, secretScore uint8) error
	// RelRow adds one rel whose endpoints are both loaded under the labels the
	// rel table declares. props are in engineRelSpec[relTable].prop order;
	// they must not be retained.
	RelRow(relTable, src, dst string, props []any) error
	// Finish stores every rel and returns the row count of each node table
	// in nodeUnwindQ, read back from the engine.
	Finish() (map[string]int64, error)
	Close()
}

// NodeColumnWriter overwrites node columns in place, for the score and signal
// refreshes. The caller holds the swap lock for writing.
type NodeColumnWriter interface {
	// SetNodeColumns sets cols on each label node whose id matches a row's
	// "id"; every row carries a value for each of cols. A row with no matching
	// node is skipped.
	SetNodeColumns(label string, cols []string, rows []map[string]any) error
	Close()
}

// rowMap pairs a row's values with their column names.
func rowMap(cols []string, vals []any) map[string]any {
	m := make(map[string]any, len(cols))
	for i, c := range cols {
		if i < len(vals) {
			m[c] = vals[i]
		}
	}
	return m
}
