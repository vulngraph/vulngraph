package graphstore

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
)

// teeEngine is a GraphEngine over a Ladybug and a native engine: every load
// and write goes to both, and every query graphstore runs is run on both and
// compared, the caller getting Ladybug's answer. A Service built on it
// exercises graphstore's own Go-built Cypher (matchSeed, neighbors, the blast
// hops, NodeCounts, nodeSignalByID, the package-host and runtime-exposure
// queries, …) with the parameters production passes.
type teeEngine struct {
	ladybug, native GraphEngine
	log             *teeLog
}

// teeLog collects the divergences a teeEngine saw.
type teeLog struct {
	mu      sync.Mutex
	queries int
	diffs   []string
	graph   *parityGraph
}

func (l *teeLog) add(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.diffs = append(l.diffs, fmt.Sprintf(format, args...))
}

func teeFactory(log *teeLog) EngineFactory {
	return func() (GraphEngine, error) {
		a, err := openAndInit(256, 0, 0)
		if err != nil {
			return nil, err
		}
		b, err := openNative(256, 0)
		if err != nil {
			a.Close()
			return nil, err
		}
		return &teeEngine{ladybug: a, native: b, log: log}, nil
	}
}

func (e *teeEngine) Read(ctx context.Context, timeout time.Duration, fn func(GraphQuerier) error) error {
	return e.ladybug.Read(ctx, timeout, func(qa GraphQuerier) error {
		return e.native.Read(ctx, timeout, func(qb GraphQuerier) error { return fn(&teeQuerier{qa, qb, e.log}) })
	})
}

func (e *teeEngine) ReadCypher(ctx context.Context, timeout time.Duration, fn func(GraphQuerier) error) error {
	return e.ladybug.ReadCypher(ctx, timeout, func(qa GraphQuerier) error {
		return e.native.ReadCypher(ctx, timeout, func(qb GraphQuerier) error { return fn(&teeQuerier{qa, qb, e.log}) })
	})
}

func (e *teeEngine) TryRead(timeout time.Duration, fn func(GraphQuerier) error) error {
	return e.ladybug.TryRead(timeout, func(qa GraphQuerier) error {
		return e.native.TryRead(timeout, func(qb GraphQuerier) error { return fn(&teeQuerier{qa, qb, e.log}) })
	})
}

func (e *teeEngine) Load(threads int) (GraphLoader, error) {
	a, err := e.ladybug.Load(threads)
	if err != nil {
		return nil, err
	}
	b, err := e.native.Load(threads)
	if err != nil {
		a.Close()
		return nil, err
	}
	return &teeLoader{a, b, e.log}, nil
}

func (e *teeEngine) Writer() (NodeColumnWriter, error) {
	a, err := e.ladybug.Writer()
	if err != nil {
		return nil, err
	}
	b, err := e.native.Writer()
	if err != nil {
		a.Close()
		return nil, err
	}
	return teeWriter{a, b, e.log}, nil
}

func (e *teeEngine) Stats() EngineStats { return e.ladybug.Stats() }

func (e *teeEngine) Close() {
	e.ladybug.Close()
	e.native.Close()
}

// teeErr records a disagreement between two engine calls and returns
// Ladybug's error.
func teeErr(log *teeLog, what string, a, b error) error {
	if (a == nil) != (b == nil) || a != nil && errorClass(a) != errorClass(b) {
		log.add("%s: ladybug %v vs native %v", what, a, b)
	}
	return a
}

type teeLoader struct {
	a, b GraphLoader
	log  *teeLog
}

func (l *teeLoader) NodeRow(label, id string, vals []any) error {
	return teeErr(l.log, "NodeRow "+id, l.a.NodeRow(label, id, vals), l.b.NodeRow(label, id, vals))
}
func (l *teeLoader) CommitNodes() error {
	return teeErr(l.log, "CommitNodes", l.a.CommitNodes(), l.b.CommitNodes())
}
func (l *teeLoader) SeedSentinels(i, s uint8) error {
	return teeErr(l.log, "SeedSentinels", l.a.SeedSentinels(i, s), l.b.SeedSentinels(i, s))
}
func (l *teeLoader) RelRow(rel, src, dst string, props []any) error {
	return teeErr(l.log, "RelRow "+rel, l.a.RelRow(rel, src, dst, props), l.b.RelRow(rel, src, dst, props))
}
func (l *teeLoader) Finish() (map[string]int64, error) {
	ca, ea := l.a.Finish()
	cb, eb := l.b.Finish()
	if !maps.Equal(ca, cb) {
		l.log.add("Finish counts: ladybug %v vs native %v", ca, cb)
	}
	return ca, teeErr(l.log, "Finish", ea, eb)
}
func (l *teeLoader) Close() {
	l.a.Close()
	l.b.Close()
}

type teeWriter struct {
	a, b NodeColumnWriter
	log  *teeLog
}

func (w teeWriter) SetNodeColumns(label string, cols []string, rows []map[string]any) error {
	return teeErr(w.log, "SetNodeColumns "+label, w.a.SetNodeColumns(label, cols, rows), w.b.SetNodeColumns(label, cols, rows))
}
func (w teeWriter) Close() {
	w.a.Close()
	w.b.Close()
}

type teeQuerier struct {
	a, b GraphQuerier
	log  *teeLog
}

// materialize runs one query on q into a parityResult; err is the query's
// own error, returned to the caller unchanged.
func materialize(q GraphQuerier, cypher string, params map[string]any, budget *ResultBudget) (parityResult, error) {
	var res ResultRows
	var err error
	if budget != nil {
		res, err = q.QueryUntrusted(cypher, *budget)
	} else {
		res, err = q.Query(cypher, params)
	}
	if err != nil {
		return parityResult{class: errorClass(err), err: err.Error()}, err
	}
	defer res.Close()
	return readParityRows(res), nil
}

func (t *teeQuerier) run(cypher string, params map[string]any, budget *ResultBudget) (ResultRows, error) {
	ra, ea := materialize(t.a, cypher, params, budget)
	rb, _ := materialize(t.b, cypher, params, budget)
	t.log.mu.Lock()
	t.log.queries++
	graph := t.log.graph
	t.log.mu.Unlock()
	again := func(q GraphQuerier) parityRunner {
		return func(text string, full bool) parityResult {
			b := budget
			if full && b != nil {
				b = &fullResultBudget
			}
			r, _ := materialize(q, text, params, b)
			return r
		}
	}
	c := comparator{graph: graph}
	first := true
	runA := func(text string, full bool) parityResult {
		if first && text == cypher && !full {
			return ra
		}
		return again(t.a)(text, full)
	}
	runB := func(text string, full bool) parityResult {
		if first && text == cypher && !full {
			first = false
			return rb
		}
		return again(t.b)(text, full)
	}
	if d := c.compare(cypher, runA, runB); d != nil {
		t.log.add("%s\n  params %v\n  %s", cypher, params, d)
	}
	if ea != nil {
		return nil, ea
	}
	return &sliceRows{res: ra}, nil
}

func (t *teeQuerier) Query(cypher string, params map[string]any) (ResultRows, error) {
	return t.run(cypher, params, nil)
}

func (t *teeQuerier) QueryUntrusted(cypher string, budget ResultBudget) (ResultRows, error) {
	return t.run(cypher, nil, &budget)
}

// sliceRows replays a materialized result.
type sliceRows struct {
	res parityResult
	i   int
}

func (r *sliceRows) Columns() []string { return r.res.cols }
func (r *sliceRows) HasNext() bool {
	return r.i < len(r.res.rows) || r.i == len(r.res.rows) && r.res.iterErr != ""
}
func (r *sliceRows) Close() {}

func (r *sliceRows) Next() ([]any, error) {
	if r.i == len(r.res.rows) {
		r.i++
		if r.res.iterErr == "result-limit" {
			return nil, ErrResultLimit
		}
		return nil, errors.New("next row: " + r.res.iterErr)
	}
	r.i++
	return slices.Clone(r.res.rows[r.i-1]), nil
}
