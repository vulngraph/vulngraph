package graphnative

// anchor.go — where a pattern part starts matching.

// anchorKey names one node position of one pattern part.
type anchorKey struct{ part, node int }

// chooseAnchor picks where part p starts: a node already bound, else one
// with an id lookup, else the node with the fewest candidates. A node whose
// own WHERE conjuncts read nothing else is counted by those conjuncts, over
// a scan cached for the run: a selective filter at the far end of a chain
// is where the chain starts, as the graph engine's planner starts it (an ENDS WITH
// on the last node of (a)-[*2..4]->(b)-[]->(c) is the anchor, not a's
// table).
func (s *matchSink) chooseAnchor(pi int, p *partPlan, row []any) int {
	for i := range p.nodes {
		if p.preBound[i] {
			return i
		}
	}
	for i := range p.nodes {
		if _, ok := p.anchors[i]; ok {
			return i
		}
	}
	best, bestN := 0, -1
	for i, np := range p.nodes {
		n := -1
		if p.path == nil || len(p.nodes) > 1 {
			n = s.filteredCount(pi, p, i, row)
		}
		if n < 0 {
			n = 0
			for t, in := range np.inSet {
				if in {
					n += s.r.tableRows(t)
				}
			}
		}
		if bestN < 0 || n < bestN {
			best, bestN = i, n
		}
	}
	return best
}

// filteredCount is how many nodes pass node i's own conjuncts, -1 when it
// has none or they read another variable. The passing nodes are kept for
// the run (charged to its memory pool).
func (s *matchSink) filteredCount(pi int, p *partPlan, i int, row []any) int {
	key := anchorKey{pi, i}
	if list, ok := s.filtered[key]; ok {
		return len(list)
	}
	checks := p.orders[i].steps[0].checks
	if len(checks) == 0 {
		return -1
	}
	slot := p.nodes[i].v.slot
	for _, ci := range checks {
		for _, d := range s.st.conj[ci].deps {
			if d != slot {
				return -1
			}
		}
	}
	list := []nodeRef{}
	s.candidates(p, i, row, func(n nodeRef) bool {
		row[slot] = n
		if s.checks(checks, row) {
			s.r.charge(slotBytes)
			list = append(list, n)
		}
		return true
	})
	row[slot] = nil
	if s.filtered == nil {
		s.filtered = map[anchorKey][]nodeRef{}
	}
	s.filtered[key] = list
	return len(list)
}
