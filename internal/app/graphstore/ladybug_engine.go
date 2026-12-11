package graphstore

// ladybug_engine.go — Ladybug as a GraphEngine: opening it, the read lanes,
// running queries and converting their values to engine-neutral ones, and the
// in-place column writer.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	ladybug "github.com/vulngraph/vulngraph/internal/graphdb/ladybug"

	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// Open opens the Ladybug graph engine. In-memory mode is used unconditionally (the
// path argument is ignored): file-backed mode can fail in some container
// runtimes (see ADR 071), and the graph is rebuilt from ClickHouse
// post-correlate, so persistence is not needed — in-memory also avoids disk I/O.
//
// poolSize and queryThreads are runtime-tunable via LADYBUG_POOL_SIZE and
// LADYBUG_QUERY_THREADS; pass 0 to use defaults (8 and 2 respectively).
// snapshotPath is the LADYBUG_SNAPSHOT_PATH for PVC-backed fast restarts; empty
// disables snapshots.
func Open(_ string, bufferPoolMB, poolSize, queryThreads int, snapshotPath string) (*Service, error) {
	if bufferPoolMB <= 0 {
		bufferPoolMB = 256
	}
	svc, err := newService(ladybugFactory(bufferPoolMB, poolSize, queryThreads), int64(bufferPoolMB)<<20, snapshotPath)
	if err != nil {
		return nil, fmt.Errorf("graphstore.Open: %w", err)
	}
	return svc, nil
}

// ladybugFactory opens fresh in-memory Ladybug databases with these settings.
func ladybugFactory(bufferMB, poolSize, queryThreads int) EngineFactory {
	return func() (GraphEngine, error) {
		db, err := openAndInit(bufferMB, poolSize, queryThreads)
		if err != nil {
			return nil, err
		}
		return db, nil
	}
}

// openAndInit opens a fresh in-memory Ladybug database and applies the current
// schema DDL to it. Used both at startup and for every SyncFromSources rebuild,
// so the new graph is always at SchemaVersion before any rows are inserted.
func openAndInit(bufferMB, poolSize, queryThreads int) (*ladybugDB, error) {
	db, err := openLadybug(":memory:", bufferMB, poolSize, queryThreads)
	if err != nil {
		return nil, fmt.Errorf("openAndInit: in-memory failed: %w", err)
	}
	wc, err := db.newWriteConn()
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("openAndInit: write conn: %w", err)
	}
	defer wc.Close()
	if err := applySchema(wc, SchemaVersion); err != nil {
		db.Close()
		return nil, fmt.Errorf("openAndInit: schema: %w", err)
	}
	return db, nil
}

// Read implements GraphEngine.
func (k *ladybugDB) Read(ctx context.Context, timeout time.Duration, fn func(GraphQuerier) error) error {
	return k.withRead(ctx, timeout, func(c *ladybug.Connection) error { return fn(ladybugQuerier{c}) })
}

// ReadCypher implements GraphEngine on the depth-capped cypherPool.
func (k *ladybugDB) ReadCypher(ctx context.Context, timeout time.Duration, fn func(GraphQuerier) error) error {
	return k.withCypher(ctx, timeout, func(c *ladybug.Connection) error { return fn(ladybugQuerier{c}) })
}

// TryRead implements GraphEngine.
func (k *ladybugDB) TryRead(timeout time.Duration, fn func(GraphQuerier) error) error {
	return k.withTryRead(timeout, func(c *ladybug.Connection) error { return fn(ladybugQuerier{c}) })
}

// Load implements GraphEngine: COPY bulk load through a dedicated write
// connection, closed with the loader.
func (k *ladybugDB) Load(threads int) (GraphLoader, error) {
	wc, err := k.newWriteConn()
	if err != nil {
		return nil, fmt.Errorf("write conn: %w", err)
	}
	ld, err := newLadybugLoader(wc, threads)
	if err != nil {
		wc.Close()
		return nil, err
	}
	ld.release = wc.Close
	return ld, nil
}

// Writer implements GraphEngine.
func (k *ladybugDB) Writer() (NodeColumnWriter, error) {
	wc, err := k.newWriteConn()
	if err != nil {
		return nil, err
	}
	return ladybugWriter{wc}, nil
}

// Stats implements GraphEngine.
func (k *ladybugDB) Stats() EngineStats {
	return EngineStats{PoolBusyHits: k.poolBusyHits.Load(), Queries: k.queryCount.Load()}
}

// ladybugWriter is the NodeColumnWriter: one UNWIND … SET per call.
type ladybugWriter struct{ conn *ladybug.Connection }

func (w ladybugWriter) SetNodeColumns(label string, cols []string, rows []map[string]any) error {
	_, err := unwindInsert(w.conn, setColumnsQuery(label, cols), rows)
	return err
}

func (w ladybugWriter) Close() { w.conn.Close() }

// setColumnsQuery builds the UNWIND … SET statement that overwrites cols on the
// label's nodes, so the statement cannot drift from the caller's column list.
func setColumnsQuery(label string, cols []string) string {
	sets := make([]string, 0, len(cols))
	for _, c := range cols {
		sets = append(sets, fmt.Sprintf("n.%s = r.%s", c, c))
	}
	return fmt.Sprintf("UNWIND $rows AS r MATCH (n:%s {id: r.id}) SET %s",
		label, strings.Join(sets, ", "))
}

// ladybugQuerier is the GraphQuerier over one pooled connection.
type ladybugQuerier struct{ conn *ladybug.Connection }

func (q ladybugQuerier) Query(cypher string, params map[string]any) (ResultRows, error) {
	if params == nil {
		res, err := q.conn.Query(cypher)
		if err != nil {
			if res != nil {
				res.Close()
			}
			return nil, err
		}
		return &ladybugRows{res: res}, nil
	}
	stmt, err := q.conn.Prepare(cypher)
	if err != nil {
		if stmt != nil {
			stmt.Close()
		}
		return nil, fmt.Errorf("prepare: %w", err)
	}
	res, err := q.conn.Execute(stmt, params)
	if err != nil {
		if res != nil {
			res.Close()
		}
		stmt.Close()
		return nil, fmt.Errorf("execute: %w", err)
	}
	return &ladybugRows{res: res, stmt: stmt}, nil
}

// QueryUntrusted prepares first and refuses the statement unless the engine
// itself planned it as read-only. graphquery.IsReadOnly stays the primary gate
// (it also blocks IO such as LOAD FROM and EXPORT DATABASE, which the engine
// counts as reads); this check means a guard/lexer divergence cannot turn into
// a write.
func (q ladybugQuerier) QueryUntrusted(cypher string, budget ResultBudget) (ResultRows, error) {
	stmt, err := q.conn.Prepare(cypher)
	if err != nil {
		if stmt != nil {
			stmt.Close()
		}
		return nil, classifyEngineError(err)
	}
	if !stmt.IsReadOnly() {
		stmt.Close()
		return nil, fmt.Errorf("%w: %w", ErrReadOnly,
			&explore.QueryRejection{Reason: "the engine plans this query as a write; only read-only queries are permitted"})
	}
	res, err := q.conn.Execute(stmt, nil)
	if err != nil {
		if res != nil {
			res.Close()
		}
		stmt.Close()
		return nil, classifyEngineError(err)
	}
	return &ladybugRows{res: res, stmt: stmt, budget: &ladybug.ResultBudget{
		Bytes: budget.Bytes, Values: budget.Values, MaxCellBytes: budget.MaxCellBytes,
		MaxCollectionItems: budget.MaxCollectionItems, MaxDepth: budget.MaxDepth,
	}}, nil
}

// ladybugRows is ResultRows over a QueryResult. A non-nil budget bounds value
// conversion (FlatTuple.GetAsMapBounded's check, applied before conversion).
type ladybugRows struct {
	res    *ladybug.QueryResult
	stmt   *ladybug.PreparedStatement
	budget *ladybug.ResultBudget
}

func (r *ladybugRows) Columns() []string { return r.res.GetColumnNames() }

func (r *ladybugRows) HasNext() bool { return r.res.HasNext() }

func (r *ladybugRows) Next() ([]any, error) {
	row, err := r.res.Next()
	if err != nil {
		return nil, fmt.Errorf("next row: %w", err)
	}
	defer row.Close()
	var vals []any
	if r.budget != nil {
		// GetAsMapBounded checks the native sizes before allocating anything.
		var m map[string]any
		m, err = row.GetAsMapBounded(r.budget)
		if errors.Is(err, ladybug.ErrResultLimit) {
			return nil, ErrResultLimit
		}
		if m != nil {
			cols := r.res.GetColumnNames()
			vals = make([]any, len(cols))
			for i, c := range cols {
				vals[i] = m[c]
			}
		}
	} else {
		vals, err = row.GetAsSlice()
	}
	for i, v := range vals {
		vals[i] = neutralValue(v)
	}
	if err != nil {
		return vals, fmt.Errorf("read row: %w", err)
	}
	return vals, nil
}

func (r *ladybugRows) Close() {
	r.res.Close()
	if r.stmt != nil {
		r.stmt.Close()
	}
}

// neutralValue converts the binding's graph values to explore's, recursively.
// Lists and STRUCT maps are fresh per row, so they are converted in place.
func neutralValue(v any) any {
	switch t := v.(type) {
	case ladybug.Node:
		return neutralNode(t)
	case ladybug.Relationship:
		return neutralRel(t)
	case ladybug.RecursiveRelationship:
		p := explore.PathValue{
			Nodes:         make([]explore.NodeValue, len(t.Nodes)),
			Relationships: make([]explore.RelValue, len(t.Relationships)),
		}
		for i, n := range t.Nodes {
			p.Nodes[i] = neutralNode(n)
		}
		for i, r := range t.Relationships {
			p.Relationships[i] = neutralRel(r)
		}
		return p
	case ladybug.InternalID:
		return neutralID(t)
	case []ladybug.MapItem:
		out := make([]explore.MapEntry, len(t))
		for i, e := range t {
			out[i] = explore.MapEntry{Key: neutralValue(e.Key), Value: neutralValue(e.Value)}
		}
		return out
	case []any:
		for i, e := range t {
			t[i] = neutralValue(e)
		}
		return t
	case map[string]any:
		for k, e := range t {
			t[k] = neutralValue(e)
		}
		return t
	default:
		return v
	}
}

func neutralID(id ladybug.InternalID) explore.ElementID {
	return explore.ElementID{TableID: id.TableID, Offset: id.Offset}
}

func neutralNode(n ladybug.Node) explore.NodeValue {
	return explore.NodeValue{ID: neutralID(n.ID), Label: n.Label, Properties: neutralValue(n.Properties).(map[string]any)}
}

func neutralRel(r ladybug.Relationship) explore.RelValue {
	return explore.RelValue{
		ID: neutralID(r.ID), SourceID: neutralID(r.SourceID), DestinationID: neutralID(r.DestinationID),
		Label: r.Label, Properties: neutralValue(r.Properties).(map[string]any),
	}
}

// engineRejectionPrefixes start liblbug's message for a query refused before
// it ran: unparseable, naming an unknown label/property/variable, or calling an
// unknown function. liblbug returns bare message strings (no error codes), so
// this prefix match is the one place the engine's wording is interpreted;
// TestExecCypher_ClassifiesEngineErrors pins it against the linked library.
var engineRejectionPrefixes = []string{"Parser exception:", "Binder exception:", "Catalog exception:"}

// engineInterrupted is liblbug's message when the per-connection query
// timeout (or an Interrupt) stops a running query.
const engineInterrupted = "Interrupted"

// classifyEngineError maps a raw liblbug error to the explore sentinels the
// transports turn into statuses: a rejection is the caller's 400, an interrupt
// a timeout. Anything else (runtime, conversion, buffer exhaustion) is
// returned unchanged — an engine failure.
func classifyEngineError(err error) error {
	msg := err.Error()
	for _, p := range engineRejectionPrefixes {
		if strings.HasPrefix(msg, p) {
			return &explore.QueryRejection{Reason: msg}
		}
	}
	if strings.HasPrefix(msg, engineInterrupted) {
		return fmt.Errorf("%w: %s", explore.ErrQueryTimeout, msg)
	}
	return err
}
