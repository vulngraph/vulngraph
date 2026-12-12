package graphnative

// reach.go — a variable-length rel matched as a set of endpoints. When
// nothing reads the walk itself and nothing downstream counts rows (the
// next projection aggregates only with DISTINCT, MIN or MAX, or is DISTINCT
// with no other aggregate, or the pattern is an EXISTS), every walk to one
// endpoint yields the same row: one breadth-first sweep per depth replaces
// enumerating walks, the way the graph engine's factorised plan avoids them.

import (
	"strings"

	"github.com/vulngraph/vulngraph/internal/cypher"
	"github.com/vulngraph/vulngraph/internal/graphmem"
)

// countRefs counts each name's appearances in a single query: as a pattern
// variable anywhere (its definition included) and in every expression. A
// name counted once is defined and never read. RETURN * or WITH * reads
// every name.
func countRefs(sq *cypher.SingleQuery) map[string]int {
	refs := map[string]int{}
	var expr func(e cypher.Expr)
	pattern := func(el *cypher.PatternElement) {
		for _, n := range el.Nodes {
			refs[n.Variable]++
			for _, p := range n.Properties {
				expr(p.Value)
			}
		}
		for _, r := range el.Rels {
			refs[r.Variable]++
			for _, p := range r.Properties {
				expr(p.Value)
			}
			if r.Recursive != nil && r.Recursive.Filter != nil {
				expr(r.Recursive.Filter.Where)
			}
		}
	}
	expr = func(e cypher.Expr) {
		walkExpr(e, func(x cypher.Expr) bool {
			switch y := x.(type) {
			case *cypher.Variable:
				refs[y.Name]++
			case *cypher.PatternExpr:
				pattern(y.Element)
				return false
			case *cypher.Subquery:
				for _, pp := range y.Pattern {
					refs[pp.Variable]++
					pattern(pp.Element)
				}
				expr(y.Where)
				return false
			case *cypher.PatternComprehension:
				pattern(y.Element)
				expr(y.Where)
				expr(y.Map)
				return false
			}
			return true
		})
	}
	projection := func(p *cypher.Projection) {
		if p.Items.Star {
			refs["*"]++
		}
		for _, it := range p.Items.Items {
			expr(it.Expr)
		}
		for _, si := range p.OrderBy {
			expr(si.Expr)
		}
	}
	for _, c := range sq.Clauses {
		switch c := c.(type) {
		case *cypher.Match:
			for _, pp := range c.Pattern {
				refs[pp.Variable]++
				pattern(pp.Element)
			}
			expr(c.Where)
		case *cypher.Unwind:
			expr(c.Expr)
		case *cypher.With:
			projection(c.Projection)
			expr(c.Where)
		case *cypher.Return:
			projection(c.Projection)
		}
	}
	return refs
}

// unread reports whether a variable is anonymous or never read.
func (b *binder) unread(name string) bool {
	return name == "" || (b.refs["*"] == 0 && b.refs[name] <= 1)
}

// setSemanticsAfter reports whether the projection after clause i ignores
// how many times a row repeats: aggregation whose every aggregate is
// DISTINCT, MIN or MAX, or DISTINCT with no other aggregate. DISTINCT
// applies after aggregation, so RETURN DISTINCT c, count(*) still counts
// every row.
func setSemanticsAfter(clauses []cypher.Clause, i int) bool {
	for _, c := range clauses[i+1:] {
		var p *cypher.Projection
		switch c := c.(type) {
		case *cypher.With:
			p = c.Projection
		case *cypher.Return:
			p = c.Projection
		default:
			continue
		}
		aggregates, sensitive := 0, false
		for _, it := range p.Items.Items {
			walkExpr(it.Expr, func(x cypher.Expr) bool {
				fc, ok := x.(*cypher.FunctionCall)
				if !ok || !isAggregate(fc.Name) {
					return true
				}
				aggregates++
				switch name := fc.Name; {
				case fc.Distinct, strings.EqualFold(name, "MIN"), strings.EqualFold(name, "MAX"):
				default:
					sensitive = true
				}
				return false
			})
		}
		if p.Distinct {
			return !sensitive
		}
		return aggregates > 0 && !sensitive && !p.Items.Star
	}
	return false
}

// reachKey names one start node's endpoint set: the walk, its direction, the
// node it ends at, and whether only the first endpoint is wanted.
type reachKey struct {
	walk  walkKey
	first bool
}

// reachEnds is reach, kept for the rest of the run when no recursive filter
// reads the row: a chain reaches the same start node from many rows (every
// row of the pattern before it), and its endpoints are the same each time.
// Without it each of those rows sweeps the same walks again.
func (s *matchSink) reachEnds(from nodeRef, rp *relPos, dirs []graphmem.Direction, reverse bool, to *nodePos, first bool, yield func(rel any, nbr nodeRef) bool) bool {
	if rp.rec.filter != nil {
		return s.reach(from, rp, dirs, to, first, yield)
	}
	k := reachKey{walk: walkKey{rp: rp, reverse: reverse, to: to, from: nodeKey(from)}, first: first}
	ends, ok := s.reachMemo[k]
	if !ok {
		s.reach(from, rp, dirs, to, first, func(_ any, n nodeRef) bool {
			ends = append(ends, n)
			return true
		})
		if s.reachMemo == nil {
			s.reachMemo = map[reachKey][]nodeRef{}
		}
		s.r.charge(entryBytes * int64(1+len(ends)))
		s.reachMemo[k] = ends
	}
	for _, n := range ends {
		if !yield(nil, n) {
			return false
		}
	}
	return true
}

// reach yields each endpoint of rp's walks from from once, with no walk
// value; with first set, only one endpoint. Level sets follow the walk's
// semantics: a node may be reached again at a later depth, and a recursive
// filter's node predicate holds for the nodes between the ends.
func (s *matchSink) reach(from nodeRef, rp *relPos, dirs []graphmem.Direction, to *nodePos, first bool, yield func(rel any, nbr nodeRef) bool) bool {
	spec := rp.rec
	f := spec.filter
	yielded := map[bfsKey]bool{}
	emit := func(n nodeRef) (bool, bool) {
		if !to.inSet[n.t] || yielded[nodeKey(n)] {
			return true, false
		}
		yielded[nodeKey(n)] = true
		n.set = to.v.set
		return yield(nil, n), true
	}
	if spec.min == 0 && spec.joined[from.t] {
		if ok, did := emit(from); !ok || (did && first) {
			return ok
		}
	}
	frontier := []nodeRef{from}
	for depth := 1; depth <= spec.max && len(frontier) > 0; depth++ {
		seen := map[bfsKey]bool{}
		var next []nodeRef
		for _, cur := range frontier {
			if depth > 1 && !s.nodeOK(f, cur) {
				continue
			}
			s.hop(cur, rp, dirs, func(e relRef, nbr nodeRef) bool {
				if !s.relOK(f, e) || seen[nodeKey(nbr)] {
					return true
				}
				seen[nodeKey(nbr)] = true
				s.r.charge(entryBytes)
				next = append(next, nbr)
				return true
			})
		}
		if depth >= spec.min {
			for _, n := range next {
				if ok, did := emit(n); !ok || (did && first) {
					return ok
				}
			}
		}
		frontier = next
	}
	return true
}
