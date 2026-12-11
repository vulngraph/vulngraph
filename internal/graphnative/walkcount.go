package graphnative

// walkcount.go — a variable-length rel matched as its endpoints with a walk
// count each. When nothing reads the walk and everything downstream only
// counts rows, every walk to one endpoint yields the same row: the rows go
// on as one row with a weight, and the walks to each endpoint are counted
// per depth instead of enumerated. An undirected [*2..3] around a hub has
// millions of walks and a few hundred endpoints.
//
// Row order is kept as far as a counting consumer can see it: endpoints
// come in the order a depth-first walk first reaches them, so the groups an
// aggregation makes appear in the same order as when every walk is pushed.

import (
	"math"

	"github.com/vulngraph/vulngraph/internal/cypher"
	"github.com/vulngraph/vulngraph/internal/graphmem"
)

// weightedSink takes n identical rows in one push.
type weightedSink interface {
	pushN(row []any, n int64) bool
}

// acceptsWeights reports whether s, and everything after it, counts rows
// without reading their order and never stops early: it can take a row
// with a weight in place of that many copies.
func acceptsWeights(s sink) bool {
	switch t := s.(type) {
	case *aggSink:
		for _, a := range t.st.aggs {
			if a.fn != "COUNT" {
				return false
			}
		}
		return true
	case *projectSink:
		return acceptsWeights(t.next)
	case *filterSink:
		return acceptsWeights(t.next)
	case *matchSink:
		return t.limit == 0 && (t.next == nil || acceptsWeights(t.next))
	}
	return false
}

func (s *projectSink) pushN(row []any, n int64) bool {
	m := s.r.mark()
	defer s.r.releaseTo(m)
	for _, it := range s.items {
		row[it.slot] = it.e.eval(s.r, row)
	}
	return s.next.(weightedSink).pushN(row, n)
}

func (s *filterSink) pushN(row []any, n int64) bool {
	if s.e.eval(s.r, row) != true {
		return true
	}
	return s.next.(weightedSink).pushN(row, n)
}

// pushN is push for n copies of row; acceptsWeights admits only COUNT.
// push takes the first copy (the group, its memory, a DISTINCT value);
// the other n-1 only add to the counts.
func (s *aggSink) pushN(row []any, n int64) bool {
	if !s.push(row) {
		return false
	}
	m := s.r.mark()
	defer s.r.releaseTo(m)
	for i, k := range s.st.keys {
		s.kv[i] = k.e.eval(s.r, row)
	}
	g := s.index[s.r.keyOf(s.kv)]
	for i, a := range s.st.aggs {
		// count(DISTINCT x) counts x once however many copies carry it.
		if a.distinct || (!a.star && a.arg.eval(s.r, row) == nil) {
			continue
		}
		g.states[i].count = addCount(g.states[i].count, n-1)
	}
	return true
}

// addCount adds n rows to a count. More than an INT64 of rows is not a
// count that enumerating them would ever reach.
func addCount(c, n int64) int64 {
	if c > math.MaxInt64-n {
		fail(ClassRuntime, "Overflow exception: Value %d + %d is not within INT64 range.", c, n)
	}
	return c + n
}

// mulWeight is a row's weight times an endpoint's walk count, false when
// it does not fit an INT64.
func mulWeight(w, c int64) (int64, bool) {
	if c != 0 && w > math.MaxInt64/c {
		return 0, false
	}
	return w * c, true
}

// countedWalk reports whether rp's walks can be counted instead of
// enumerated in this sink: a plain walk nothing reads, under consumers
// that only count.
func (s *matchSink) countedWalk(rp *relPos) bool {
	if rp.rec == nil || rp.rec.kind != cypher.RecursiveWalk || rp.valued || s.limit != 0 {
		return false
	}
	return s.next == nil || acceptsWeights(s.next)
}

// walkEnd is one endpoint of a variable-length rel and how many walks
// reach it.
type walkEnd struct {
	node  nodeRef
	walks int64
}

// walkKey names one counted expansion: the rel, its direction in the
// match order, its far node and the node it starts from.
type walkKey struct {
	rp      *relPos
	reverse bool
	to      *nodePos
	from    bfsKey
}

// walkEnds is countWalks, kept for the rest of the run when no recursive
// filter reads the row: a chain reaches the same start node from many rows
// (every caller of a hub), and its walks are the same each time.
func (s *matchSink) walkEnds(from nodeRef, rp *relPos, dirs []graphmem.Direction, reverse bool, to *nodePos) ([]walkEnd, bool) {
	if rp.rec.filter != nil {
		return s.countWalks(from, rp, dirs, to)
	}
	k := walkKey{rp: rp, reverse: reverse, to: to, from: nodeKey(from)}
	if e, ok := s.walkMemo[k]; ok {
		return e.ends, e.ok
	}
	ends, ok := s.countWalks(from, rp, dirs, to)
	if s.walkMemo == nil {
		s.walkMemo = map[walkKey]memoEnds{}
	}
	s.r.charge(int64(entryBytes * (1 + len(ends))))
	s.walkMemo[k] = memoEnds{ends: ends, ok: ok}
	return ends, ok
}

type memoEnds struct {
	ends []walkEnd
	ok   bool
}

// walkState is a node at a depth of the walk.
type walkState struct {
	node  bfsKey
	depth int
}

// countWalks is walk's endpoints from from with the number of walks to
// each, in the order walk first yields them; false when a count does not
// fit an INT64, and the caller enumerates instead.
//
// A depth-first sweep that expands each (node, depth) once finds the
// endpoints in walk's first-yield order: a repeated state's endpoints were
// all yielded the first time. It evaluates the recursive filter in walk's
// order too, so a failing predicate fails on the same node. The counts are
// then summed level by level over the edges that sweep kept.
func (s *matchSink) countWalks(from nodeRef, rp *relPos, dirs []graphmem.Direction, to *nodePos) ([]walkEnd, bool) {
	spec := rp.rec
	f := spec.filter
	expanded := map[walkState][]nodeRef{}
	endIx := map[bfsKey]int{}
	var ends []walkEnd
	isEnd := func(cur nodeRef, depth int) bool {
		return depth >= spec.min && to.inSet[cur.t] && (depth > 0 || spec.joined[cur.t])
	}
	var visit func(cur nodeRef, depth int)
	visit = func(cur nodeRef, depth int) {
		st := walkState{node: nodeKey(cur), depth: depth}
		if _, done := expanded[st]; done {
			return
		}
		expanded[st] = nil
		if isEnd(cur, depth) {
			if _, seen := endIx[st.node]; !seen {
				end := cur
				end.set = to.v.set
				endIx[st.node] = len(ends)
				ends = append(ends, walkEnd{node: end})
			}
		}
		if depth == spec.max || (depth > 0 && !s.nodeOK(f, cur)) {
			return
		}
		var nbrs []nodeRef
		s.hop(cur, rp, dirs, func(e relRef, nbr nodeRef) bool {
			if s.relOK(f, e) {
				nbrs = append(nbrs, nbr)
				visit(nbr, depth+1)
			}
			return true
		})
		expanded[st] = nbrs
	}
	visit(from, 0)
	s.r.checkTransient(int64(entryBytes * (len(expanded) + len(ends))))

	level := map[bfsKey]int64{nodeKey(from): 1}
	refs := map[bfsKey]nodeRef{nodeKey(from): from}
	for depth := 0; depth <= spec.max && len(level) > 0; depth++ {
		next := map[bfsKey]int64{}
		for k, walks := range level {
			if isEnd(refs[k], depth) {
				e := &ends[endIx[k]]
				if e.walks > math.MaxInt64-walks {
					return nil, false
				}
				e.walks += walks
			}
			for _, nbr := range expanded[walkState{node: k, depth: depth}] {
				nk := nodeKey(nbr)
				if next[nk] > math.MaxInt64-walks {
					return nil, false
				}
				next[nk] += walks
				refs[nk] = nbr
			}
		}
		level = next
	}
	return ends, true
}

// expandCounted is expand for a counted walk: each endpoint once, the
// row's weight multiplied by its walk count while the rest of the match
// runs. A count that overflows is enumerated as walk would.
func (s *matchSink) expandCounted(from nodeRef, rp *relPos, reverse bool, to *nodePos, yield func(rel any, nbr nodeRef) bool) bool {
	dirs := directions(rp.dir, reverse)
	ends, ok := s.walkEnds(from, rp, dirs, reverse, to)
	if !ok {
		return s.walk(from, rp, dirs, reverse, to, yield)
	}
	w := s.weight
	defer func() { s.weight = w }()
	for _, e := range ends {
		if nw, ok := mulWeight(w, e.walks); ok {
			s.weight = nw
			if !yield(nil, e.node) {
				return false
			}
			continue
		}
		s.weight = w
		for range e.walks {
			if !yield(nil, e.node) {
				return false
			}
		}
	}
	return true
}
