package graphnative

import (
	"slices"

	"github.com/vulngraph/vulngraph/internal/cypher"
	"github.com/vulngraph/vulngraph/internal/graphmem"
)

// matchSink runs a MATCH for every incoming row. Matching is a depth-first
// walk that binds slots in the shared row, so a row is only stable for the
// duration of a push; stages that keep rows copy them.
//
// The dialect matches under homomorphism: nothing stops a pattern reusing a node
// or a relationship (measured: (a)-[r1]-(b)-[r2]-(c) returns r1 = r2), and a
// variable-length rel walks (edges repeat, including straight back).
type matchSink struct {
	r       *runner
	st      *matchStage
	next    sink
	emitted int64
	// weight is how many identical rows the current row stands for: the
	// row pushed in times the walks counted on the way (walkcount.go).
	weight int64
	// walkMemo keeps counted walks for the run (walkcount.go), and
	// reachMemo walks' endpoint sets (reach.go).
	walkMemo  map[walkKey]memoEnds
	reachMemo map[reachKey][]nodeRef
	// limit stops after this many matches (EXISTS); 0 is unbounded.
	limit int
	// row is the row being matched, which a recursive filter evaluates
	// its predicates in.
	row []any
	// filtered caches, per part and node position, the nodes passing that
	// node's own WHERE conjuncts, so the anchor choice can count them.
	filtered map[anchorKey][]nodeRef
	// states are the partial matches the pushed row reached (dedupe.go).
	states     map[stateKey]bool
	stateBytes int64
}

func (ms *matchStage) open(r *runner, next sink) sink { return &matchSink{r: r, st: ms, next: next} }

func (s *matchSink) push(row []any) bool { return s.pushN(row, 1) }

// pushN matches n identical rows at once; only a sink that acceptsWeights
// is pushed more than one.
func (s *matchSink) pushN(row []any, n int64) bool {
	s.emitted = 0
	s.weight = n
	s.row = row
	s.resetStates()
	if s.checks(s.st.pre, row) {
		if !s.part(0, row) {
			return false
		}
	}
	if s.st.optional && s.emitted == 0 {
		for _, sl := range s.st.newSlots {
			row[sl] = nil
		}
		return s.forward(row)
	}
	return true
}

// forward pushes the matched row to the next stage with its weight.
func (s *matchSink) forward(row []any) bool {
	if s.weight == 1 {
		return s.next.push(row)
	}
	return s.next.(weightedSink).pushN(row, s.weight)
}

func (s *matchSink) done() {
	if s.next != nil {
		s.next.done()
	}
}

func (s *matchSink) checks(idx []int, row []any) bool {
	for _, ci := range idx {
		if s.st.conj[ci].eval(s.r, row) != true {
			return false
		}
	}
	return true
}

// part matches part pi and everything after it.
func (s *matchSink) part(pi int, row []any) bool {
	if pi == len(s.st.parts) {
		s.emitted += s.weight
		if s.next == nil {
			return s.limit == 0 || s.emitted < int64(s.limit)
		}
		return s.forward(row)
	}
	p := s.st.parts[pi]
	a := s.chooseAnchor(pi, p, row)
	o := p.order(a)
	anchor := p.nodes[a]
	if list, ok := s.filtered[anchorKey{pi, a}]; ok {
		// The anchor's own filters already ran over its tables.
		for _, n := range list {
			row[anchor.v.slot] = n
			if !s.step(pi, o, 1, row) {
				return false
			}
		}
		return true
	}
	return s.candidates(p, a, row, func(n nodeRef) bool {
		if !p.preBound[a] {
			row[anchor.v.slot] = n
		}
		if (p.path == nil || len(o.steps) > 1) && !s.checks(o.steps[0].checks, row) {
			return true
		}
		return s.step(pi, o, 1, row)
	})
}

func (r *runner) tableRows(t int) int {
	nt := &r.cat.nodes[t]
	if !nt.backed {
		return len(nt.meta)
	}
	return r.snap.NodeCount(nt.label)
}

// candidates yields the nodes the anchor of part p can bind to.
func (s *matchSink) candidates(p *partPlan, a int, row []any, yield func(nodeRef) bool) bool {
	np := p.nodes[a]
	if p.preBound[a] {
		n, ok := row[np.v.slot].(nodeRef)
		if !ok || !np.inSet[n.t] {
			return true
		}
		return yield(n)
	}
	if an, ok := p.anchors[a]; ok {
		if ids, ok := s.r.anchorIDs(an.e.eval(s.r, row), an.in); ok {
			for _, id := range ids {
				for t, in := range np.inSet {
					if !in {
						continue
					}
					s.r.tick()
					if n, found := s.r.lookup(t, id); found {
						n.set = np.v.set
						if !yield(n) {
							return false
						}
					}
				}
			}
			return true
		}
	}
	for t, in := range np.inSet {
		if !in {
			continue
		}
		if !s.r.scan(t, func(row uint32) bool {
			s.r.tick()
			return yield(nodeRef{t: t, row: row, set: np.v.set})
		}) {
			return false
		}
	}
	return true
}

// anchorIDs reads an id anchor's value: one string, or a list of strings
// (deduplicated, as IN is a filter). Anything else is not usable for a
// lookup and the caller scans instead.
func (r *runner) anchorIDs(v any, in bool) ([]string, bool) {
	if !in {
		s, ok := v.(string)
		return []string{s}, ok
	}
	list, ok := v.(*listVal)
	if !ok {
		return nil, v == nil
	}
	// The ids are deduplicated in a map and kept in a slice.
	r.checkTransient(int64(len(list.items)) * (entryBytes + stringBytes))
	seen := map[string]bool{}
	var out []string
	for _, e := range list.items {
		r.tick()
		if e == nil {
			continue
		}
		s, ok := e.(string)
		if !ok {
			return nil, false
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, true
}

func (r *runner) lookup(t int, id string) (nodeRef, bool) {
	nt := &r.cat.nodes[t]
	if !nt.backed {
		for i, m := range nt.meta {
			if m[0] == id {
				return nodeRef{t: t, row: nt.metaRows[i]}, true
			}
		}
		return nodeRef{}, false
	}
	n, ok := r.snap.Lookup(nt.label, id)
	if !ok || !r.vis.Shows(n) {
		return nodeRef{}, false
	}
	return nodeRef{t: t, row: n.Row}, true
}

// step runs o.steps[k:] then the parts after pi.
func (s *matchSink) step(pi int, o *order, k int, row []any) bool {
	if o.live != nil && s.seenState(o, k, row) {
		return true
	}
	p := s.st.parts[pi]
	if k == len(o.steps) {
		if p.path != nil {
			row[p.path.slot] = s.assemblePath(p, row)
			if !s.checks(o.steps[k-1].checks, row) {
				return true
			}
		}
		return s.part(pi+1, row)
	}
	st := &o.steps[k]
	from, ok := row[p.nodes[st.from].v.slot].(nodeRef)
	if !ok {
		return true
	}
	rp, to := p.rels[st.rel], p.nodes[st.to]
	expand := s.expand
	switch {
	case rp.setWalk && !st.toBound:
		first := st.leaf && p.unread[st.to]
		expand = func(from nodeRef, rp *relPos, reverse bool, to *nodePos, yield func(rel any, nbr nodeRef) bool) bool {
			return s.reachEnds(from, rp, directions(rp.dir, reverse), reverse, to, first, yield)
		}
	case s.countedWalk(rp):
		expand = s.expandCounted
	}
	return expand(from, rp, st.reverse, to, func(rel any, nbr nodeRef) bool {
		if st.toBound {
			cur, ok := row[to.v.slot].(nodeRef)
			if !ok || cur.t != nbr.t || cur.row != nbr.row {
				return true
			}
		} else {
			row[to.v.slot] = nbr
		}
		if st.relBound {
			cur, ok := row[rp.v.slot].(relRef)
			r2, _ := rel.(relRef)
			if !ok || cur.t != r2.t || cur.edge != r2.edge {
				return true
			}
		} else {
			row[rp.v.slot] = rel
		}
		if p.path != nil && k == len(o.steps)-1 {
			// The path is complete only after the last step: its checks
			// wait for it, in the k == len branch above.
			return s.step(pi, o, k+1, row)
		}
		if !s.checks(st.checks, row) {
			return true
		}
		return s.step(pi, o, k+1, row)
	})
}

// assemblePath builds a part's path value in pattern order, every element
// rendered with the path's own property sets, except the rels and nodes of
// a variable-length rel whose recursive filter projects properties: those
// keep the projection (measured).
func (s *matchSink) assemblePath(p *partPlan, row []any) *pathVal {
	pv := &pathVal{}
	node := func(n nodeRef, set int) {
		n.set = set
		pv.nodes = append(pv.nodes, n)
	}
	rel := func(r relRef, set int) {
		r.set = set
		pv.rels = append(pv.rels, r)
	}
	for i, np := range p.nodes {
		n, ok := row[np.v.slot].(nodeRef)
		if !ok {
			return nil
		}
		node(n, p.path.midSet)
		if i == len(p.rels) {
			break
		}
		switch r := row[p.rels[i].v.slot].(type) {
		case relRef:
			rel(r, p.path.set)
		case *pathVal:
			nodeSet, relSet := p.path.midSet, p.path.set
			if f := p.rels[i].rec.filter; f != nil {
				if f.projectsNodes {
					nodeSet = p.rels[i].v.midSet
				}
				if f.projectsRels {
					relSet = p.rels[i].v.set
				}
			}
			for _, m := range r.nodes {
				node(m, nodeSet)
			}
			for _, e := range r.rels {
				rel(e, relSet)
			}
		}
	}
	return pv
}

func flip(d graphmem.Direction) graphmem.Direction {
	if d == graphmem.Out {
		return graphmem.In
	}
	return graphmem.Out
}

// directions are the graphmem directions a rel pattern walks from its left
// node to its right node.
func directions(d cypher.Direction, reverse bool) []graphmem.Direction {
	var out []graphmem.Direction
	switch d {
	case cypher.DirectionOut:
		out = []graphmem.Direction{graphmem.Out}
	case cypher.DirectionIn:
		out = []graphmem.Direction{graphmem.In}
	default:
		// An undirected self-loop is found once each way, so twice
		// (measured).
		return []graphmem.Direction{graphmem.Out, graphmem.In}
	}
	if reverse {
		out[0] = flip(out[0])
	}
	return out
}

// hop yields from's single-hop neighbours over rp.
func (s *matchSink) hop(from nodeRef, rp *relPos, dirs []graphmem.Direction, yield func(e relRef, nbr nodeRef) bool) bool {
	nt := &s.r.cat.nodes[from.t]
	if !nt.backed {
		return true
	}
	gn := graphmem.NodeRef{Label: nt.label, Row: from.row}
	for _, t := range rp.walk {
		rel := s.r.cat.rels[t].rel
		for _, d := range dirs {
			edges, nbrs, nbrLabel := s.r.snap.Neighbours(gn, rel, d)
			nbrTable := s.r.cat.byLabel[nbrLabel]
			for _, e := range edges {
				s.r.tick()
				if !s.r.vis.Shows(graphmem.NodeRef{Label: nbrLabel, Row: nbrs[e]}) {
					continue
				}
				ref := relRef{t: t, edge: e, set: rp.v.set}
				if !yield(ref, nodeRef{t: nbrTable, row: nbrs[e]}) {
					return false
				}
			}
		}
	}
	return true
}

// expand yields (rel value, far node) pairs for one rel of a chain, the far
// node restricted to to's tables.
func (s *matchSink) expand(from nodeRef, rp *relPos, reverse bool, to *nodePos, yield func(rel any, nbr nodeRef) bool) bool {
	dirs := directions(rp.dir, reverse)
	if rp.rec == nil {
		return s.hop(from, rp, dirs, func(e relRef, nbr nodeRef) bool {
			if !to.inSet[nbr.t] {
				return true
			}
			nbr.set = to.v.set
			return yield(e, nbr)
		})
	}
	switch rp.rec.kind {
	case cypher.RecursiveShortest, cypher.RecursiveAllShortest:
		return s.shortest(from, rp, dirs, reverse, to, yield)
	}
	return s.walk(from, rp, dirs, reverse, to, yield)
}

// walkHop is one hop of a variable-length walk.
type walkHop struct {
	rel  relRef
	node nodeRef
}

// walk enumerates every walk of rp.rec.min..max hops from from (TRAIL: no
// repeated rel; ACYCLIC: no repeated node). A recursive filter's node
// predicate holds for the nodes between the ends, not the ends (measured).
func (s *matchSink) walk(from nodeRef, rp *relPos, dirs []graphmem.Direction, reverse bool, to *nodePos, yield func(rel any, nbr nodeRef) bool) bool {
	spec := rp.rec
	f := spec.filter
	var stack []walkHop
	var visit func(cur nodeRef, depth int) bool
	visit = func(cur nodeRef, depth int) bool {
		if depth >= spec.min && to.inSet[cur.t] && (depth > 0 || spec.joined[cur.t]) {
			end := cur
			end.set = to.v.set
			if !yield(s.recursiveValue(rp, stack, reverse), end) {
				return false
			}
		}
		if depth == spec.max || (depth > 0 && !s.nodeOK(f, cur)) {
			return true
		}
		return s.hop(cur, rp, dirs, func(e relRef, nbr nodeRef) bool {
			if !s.relOK(f, e) {
				return true
			}
			switch spec.kind {
			case cypher.RecursiveTrail:
				if slices.ContainsFunc(stack, func(h walkHop) bool { return h.rel.t == e.t && h.rel.edge == e.edge }) {
					return true
				}
			case cypher.RecursiveAcyclic:
				if sameNode(nbr, from) || slices.ContainsFunc(stack, func(h walkHop) bool { return sameNode(h.node, nbr) }) {
					return true
				}
			}
			stack = append(stack, walkHop{rel: e, node: nbr})
			ok := visit(nbr, depth+1)
			stack = stack[:len(stack)-1]
			return ok
		})
	}
	return visit(from, 0)
}

func sameNode(a, b nodeRef) bool { return a.t == b.t && a.row == b.row }

// recursiveValue is a variable-length rel's value: the rels walked and the
// nodes between the ends, in pattern order.
func (s *matchSink) recursiveValue(rp *relPos, hops []walkHop, reverse bool) any {
	if !rp.valued {
		return nil
	}
	pv := &pathVal{rels: make([]relRef, len(hops))}
	if len(hops) > 1 {
		pv.nodes = make([]nodeRef, len(hops)-1)
	} else {
		pv.nodes = []nodeRef{}
	}
	for i, h := range hops {
		pv.rels[i] = h.rel
		if i < len(hops)-1 {
			n := h.node
			n.set = rp.v.midSet
			pv.nodes[i] = n
		}
	}
	if reverse {
		slices.Reverse(pv.rels)
		slices.Reverse(pv.nodes)
	}
	return pv
}

type bfsParent struct {
	node bfsKey
	rel  relRef
	ref  nodeRef
}

// bfsKey is a node's identity, without the property set it renders with.
type bfsKey struct {
	t   int
	row uint32
}

func nodeKey(n nodeRef) bfsKey { return bfsKey{t: n.t, row: n.row} }

// shortest is * SHORTEST and * ALL SHORTEST: a breadth-first search from
// from, then one shortest path (or every one) to each node it reached
// within the bounds. A recursive filter's node predicate holds for every
// node but the source, the far end included (measured).
func (s *matchSink) shortest(from nodeRef, rp *relPos, dirs []graphmem.Direction, reverse bool, to *nodePos, yield func(rel any, nbr nodeRef) bool) bool {
	spec := rp.rec
	f := spec.filter
	all := spec.kind == cypher.RecursiveAllShortest
	dist := map[bfsKey]int{nodeKey(from): 0}
	parents := map[bfsKey][]bfsParent{}
	refs := map[bfsKey]nodeRef{nodeKey(from): from}
	var order []bfsKey
	frontier := []nodeRef{from}
	for depth := 1; depth <= spec.max && len(frontier) > 0; depth++ {
		var next []nodeRef
		for _, cur := range frontier {
			ck := nodeKey(cur)
			s.hop(cur, rp, dirs, func(e relRef, nbr nodeRef) bool {
				if !s.relOK(f, e) || !s.nodeOK(f, nbr) {
					return true
				}
				nk := nodeKey(nbr)
				d, seen := dist[nk]
				switch {
				case !seen:
					dist[nk] = depth
					refs[nk] = nbr
					parents[nk] = []bfsParent{{node: ck, rel: e, ref: cur}}
					order = append(order, nk)
					next = append(next, nbr)
				case all && d == depth:
					parents[nk] = append(parents[nk], bfsParent{node: ck, rel: e, ref: cur})
				}
				return true
			})
		}
		frontier = next
	}
	for _, nk := range order {
		d := dist[nk]
		end := refs[nk]
		if d < spec.min || !to.inSet[end.t] {
			continue
		}
		end.set = to.v.set
		ok := s.pathsTo(nk, nil, parents, all, func(hops []walkHop) bool {
			return yield(s.recursiveValue(rp, hops, reverse), end)
		})
		if !ok {
			return false
		}
	}
	return true
}

// pathsTo follows BFS parents back to the source, yielding each path in
// walk order: the first parent only, or all of them.
func (s *matchSink) pathsTo(nk bfsKey, suffix []walkHop, parents map[bfsKey][]bfsParent, all bool, yield func([]walkHop) bool) bool {
	ps, ok := parents[nk]
	if !ok {
		hops := slices.Clone(suffix)
		slices.Reverse(hops)
		return yield(hops)
	}
	if !all {
		ps = ps[:1]
	}
	for _, p := range ps {
		s.r.tick()
		node := nodeRef{t: nk.t, row: nk.row}
		if !s.pathsTo(p.node, append(suffix, walkHop{rel: p.rel, node: node}), parents, all, yield) {
			return false
		}
	}
	return true
}

// existsPattern binds a pattern predicate, EXISTS or COUNT subquery: a
// MATCH over the current row whose variables do not escape.
func (b *binder) existsPattern(parts []*cypher.PatternPart, where cypher.Expr, hint *cypher.JoinNode, k cypher.SubqueryKind, name string) *cexpr {
	saved := b.sc
	inner := newScope()
	for _, n := range saved.order {
		inner.declare(saved.vars[n])
	}
	b.sc = inner
	savedSet := b.setSemantics
	b.setSemantics = k == cypher.SubqueryExists
	ms := b.bindPatternMatch(parts, where, hint, false)
	b.sc, b.setSemantics = saved, savedSet
	var deps []int
	outer := map[int]bool{}
	for _, v := range saved.vars {
		outer[v.slot] = true
	}
	collect := func(slots []int) {
		for _, d := range slots {
			if outer[d] && !slices.Contains(deps, d) {
				deps = append(deps, d)
			}
		}
	}
	for _, c := range ms.conj {
		collect(c.deps)
	}
	for _, p := range ms.parts {
		for _, np := range p.nodes {
			collect([]int{np.v.slot})
		}
		for _, rp := range p.rels {
			collect([]int{rp.v.slot})
		}
	}
	if k == cypher.SubqueryCount {
		return &cexpr{k: tInt64, name: nameOf(name), deps: deps, eval: func(r *runner, row []any) any {
			m := &matchSink{r: r, st: ms}
			m.push(row)
			return m.emitted
		}}
	}
	return &cexpr{k: tBool, name: nameOf(name), deps: deps, eval: func(r *runner, row []any) any {
		m := &matchSink{r: r, st: ms, limit: 1}
		m.push(row)
		return m.emitted > 0
	}}
}

// scan yields every row of node table t.
func (r *runner) scan(t int, yield func(row uint32) bool) bool {
	nt := &r.cat.nodes[t]
	if !nt.backed {
		for _, row := range nt.metaRows {
			if !yield(row) {
				return false
			}
		}
		return true
	}
	for n := range r.snap.LabelScan(nt.label) {
		if !r.vis.Shows(n) {
			continue
		}
		if !yield(n.Row) {
			return false
		}
	}
	return true
}
