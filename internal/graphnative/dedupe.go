package graphnative

// dedupe.go — partial matches deduplicated under set semantics. When nothing
// after a MATCH counts its rows (the next projection aggregates only with
// DISTINCT, MIN or MAX, or is DISTINCT with no other aggregate:
// setSemanticsAfter), two partial matches that agree on every slot still to
// be read lead to the same rows downstream, so the second is skipped. A chain
// whose middle is unread then costs its distinct states rather than their
// product: (a)<--(b)<--(c)-[*]->(d) under min(a.x) GROUP BY d expands each
// (a, c) once, not once per b.
//
// A slot is live at a step when the stage's output reads it, or when a
// later step, check or part reads it. A part that binds a path is not
// deduplicated: the path reads every element.

import (
	"encoding/binary"
	"sort"
)

// liveSlots is, for each step k of an order (and k == len(steps), the end
// of the part), the slots bound before k that decide what follows: those
// the stage's output reads, or that steps k.. or later parts read.
func liveSlots(p *partPlan, steps []step) [][]int {
	ms := p.stage
	// read: the stage's own slots whose variable is read after it, and every
	// slot later parts of the stage touch.
	read := map[int]bool{}
	for i, np := range p.nodes {
		if !p.unread[i] {
			read[np.v.slot] = true
		}
	}
	for i, rp := range p.rels {
		if p.relRead[i] {
			read[rp.v.slot] = true
		}
	}
	for qi, q := range ms.parts {
		if qi < p.ix {
			for i, np := range q.nodes {
				if !q.unread[i] {
					read[np.v.slot] = true
				}
			}
			for i, rp := range q.rels {
				if q.relRead[i] {
					read[rp.v.slot] = true
				}
			}
			if q.path != nil {
				read[q.path.slot] = true
			}
			continue
		}
		if qi == p.ix {
			continue
		}
		for _, np := range q.nodes {
			read[np.v.slot] = true
		}
		for _, rp := range q.rels {
			read[rp.v.slot] = true
		}
		for _, ci := range q.conj {
			for _, d := range ms.conj[ci].deps {
				read[d] = true
			}
		}
	}
	// bound: this part's slots in the order steps bind them, and the earlier
	// parts' slots, bound before the part runs.
	var earlier []int
	for s, pi := range ms.partOf {
		if pi < p.ix {
			earlier = append(earlier, s)
		}
	}
	boundAt := make([][]int, len(steps))
	for k, st := range steps {
		if k == 0 {
			if !p.preBound[st.to] {
				boundAt[k] = append(boundAt[k], p.nodes[st.to].v.slot)
			}
			continue
		}
		if !st.toBound {
			boundAt[k] = append(boundAt[k], p.nodes[st.to].v.slot)
		}
		if !st.relBound {
			boundAt[k] = append(boundAt[k], p.rels[st.rel].v.slot)
		}
	}
	live := make([][]int, len(steps)+1)
	any := false
	need := map[int]bool{}
	for s := range read {
		need[s] = true
	}
	for k := len(steps); k >= 1; k-- {
		if k < len(steps) {
			st := steps[k]
			need[p.nodes[st.from].v.slot] = true
			if st.toBound {
				need[p.nodes[st.to].v.slot] = true
			}
			if st.relBound {
				need[p.rels[st.rel].v.slot] = true
			}
			for _, ci := range st.checks {
				for _, d := range ms.conj[ci].deps {
					need[d] = true
				}
			}
		}
		var out []int
		bound := len(earlier)
		for _, s := range earlier {
			if need[s] {
				out = append(out, s)
			}
		}
		for j := range k {
			bound += len(boundAt[j])
			for _, s := range boundAt[j] {
				if need[s] {
					out = append(out, s)
				}
			}
		}
		// With every bound slot live, two states agree only on a repeated
		// binding, which matching never makes: the check would cost a key a
		// step for nothing.
		if len(out) < bound {
			sort.Ints(out)
			live[k] = out
			any = true
		}
	}
	if !any {
		return nil
	}
	return live
}

// stateKey names a partial match: the order, the step and its live slots'
// values.
type stateKey struct {
	o    *order
	k    int
	vals string
}

// seenState reports whether this pushed row already reached step k of o with
// the same live values, and records it otherwise. The record lasts for the
// row: what the pushed row binds is constant within it.
func (s *matchSink) seenState(o *order, k int, row []any) bool {
	live := o.live[k]
	if live == nil {
		return false
	}
	key := stateKey{o: o, k: k, vals: s.stateVals(live, row)}
	if s.states[key] {
		return true
	}
	if s.states == nil {
		s.states = map[stateKey]bool{}
	}
	n := int64(len(key.vals)) + entryBytes
	s.r.charge(n)
	s.stateBytes += n
	s.states[key] = true
	return false
}

// resetStates forgets the previous pushed row's states.
func (s *matchSink) resetStates() {
	if s.states == nil {
		return
	}
	s.r.uncharge(s.stateBytes)
	s.states, s.stateBytes = nil, 0
}

// stateVals encodes the live slots' values: nodes and rels, nearly always
// all a state holds, as fixed-width ids, and anything else as keyOf does.
func (s *matchSink) stateVals(live []int, row []any) string {
	buf := make([]byte, 0, 9*len(live))
	for _, sl := range live {
		switch v := row[sl].(type) {
		case nodeRef:
			buf = append(buf, 'N')
			buf = binary.LittleEndian.AppendUint32(buf, uint32(v.t))
			buf = binary.LittleEndian.AppendUint32(buf, v.row)
		case relRef:
			buf = append(buf, 'R')
			buf = binary.LittleEndian.AppendUint32(buf, uint32(v.t))
			buf = binary.LittleEndian.AppendUint64(buf, uint64(v.edge))
		case nil:
			buf = append(buf, '_')
		default:
			vals := make([]any, len(live))
			for i, sl := range live {
				vals[i] = row[sl]
			}
			return "V" + s.r.keyOf(vals)
		}
	}
	return string(buf)
}
