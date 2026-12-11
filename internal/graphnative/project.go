package graphnative

import (
	"math/big"
	"slices"
)

// projectStage writes each item to its slot.
type projectStage struct{ items []projItem }

type projectSink struct {
	r     *runner
	items []projItem
	next  sink
}

func (s *projectStage) open(r *runner, next sink) sink {
	return &projectSink{r: r, items: s.items, next: next}
}

func (s *projectSink) push(row []any) bool {
	m := s.r.mark()
	defer s.r.releaseTo(m)
	for _, it := range s.items {
		row[it.slot] = it.e.eval(s.r, row)
	}
	return s.next.push(row)
}

func (s *projectSink) done() { s.next.done() }

// filterStage passes rows whose predicate is true (WITH … WHERE).
type filterStage struct{ e *cexpr }

type filterSink struct {
	r    *runner
	e    *cexpr
	next sink
}

func (s *filterStage) open(r *runner, next sink) sink { return &filterSink{r: r, e: s.e, next: next} }

func (s *filterSink) push(row []any) bool {
	if s.e.eval(s.r, row) != true {
		return true
	}
	return s.next.push(row)
}

func (s *filterSink) done() { s.next.done() }

// unwindStage binds each element of a list.
type unwindStage struct {
	e    *cexpr
	slot int
}

type unwindSink struct {
	r    *runner
	st   *unwindStage
	next sink
}

func (s *unwindStage) open(r *runner, next sink) sink { return &unwindSink{r: r, st: s, next: next} }

func (s *unwindSink) push(row []any) bool {
	m := s.r.mark()
	defer s.r.releaseTo(m)
	v := s.st.e.eval(s.r, row)
	list, _ := v.(*listVal)
	if list == nil {
		return true
	}
	for _, e := range list.items {
		s.r.tick()
		row[s.st.slot] = e
		if !s.next.push(row) {
			return false
		}
	}
	return true
}

func (s *unwindSink) done() { s.next.done() }

// distinctStage drops rows whose slots repeat an earlier row's.
type distinctStage struct{ slots []int }

type distinctSink struct {
	r     *runner
	slots []int
	seen  map[string]bool
	next  sink
	vals  []any
}

func (s *distinctStage) open(r *runner, next sink) sink {
	return &distinctSink{r: r, slots: s.slots, seen: map[string]bool{}, next: next, vals: make([]any, len(s.slots))}
}

func (s *distinctSink) push(row []any) bool {
	for i, sl := range s.slots {
		s.vals[i] = row[sl]
	}
	k := s.r.keyOf(s.vals)
	if s.seen[k] {
		return true
	}
	s.r.charge(int64(len(k)) + entryBytes)
	s.seen[k] = true
	return s.next.push(row)
}

func (s *distinctSink) done() { s.next.done() }

// sortKey is one ORDER BY key.
type sortKey struct {
	e    *cexpr
	desc bool
}

// sortStage sorts every row it receives, then passes them on. With a SKIP
// and LIMIT after it (top), it keeps only the rows that can reach them.
type sortStage struct {
	keys []sortKey
	top  *limitStage
}

type sortedRow struct {
	row   []any
	keys  []any
	bytes int64 // charged to the pool while the row is held
}

type sortSink struct {
	r    *runner
	keys []sortKey
	rows []sortedRow
	next sink
	keep int // rows a top-k sort keeps; 0 keeps all
}

func (s *sortStage) open(r *runner, next sink) sink {
	ss := &sortSink{r: r, keys: s.keys, next: next}
	if s.top != nil && s.top.limit != nil {
		ss.keep = int(countValue(s.top.limit.eval(r, nil), "LIMIT"))
		if s.top.skip != nil {
			ss.keep += int(countValue(s.top.skip.eval(r, nil), "SKIP"))
		}
		ss.keep = max(ss.keep, 1)
	}
	return ss
}

// topKSlack is how many rows past twice its keep a top-k sort gathers
// before it sorts and cuts, so a small LIMIT does not sort every few rows.
const topKSlack = 1024

func (s *sortSink) less(a, b sortedRow) int {
	s.r.tick()
	for i, k := range s.keys {
		c := s.r.sortCompare(a.keys[i], b.keys[i])
		if k.desc {
			c = -c
		}
		if c != 0 {
			return c
		}
	}
	return 0
}

func (s *sortSink) push(row []any) bool {
	s.r.tick()
	m := s.r.mark()
	defer s.r.releaseTo(m)
	kv := make([]any, len(s.keys))
	for i, k := range s.keys {
		kv[i] = k.e.eval(s.r, row)
	}
	n := s.r.holdRow(row) + s.r.holdRow(kv)
	s.rows = append(s.rows, sortedRow{row: slices.Clone(row), keys: kv, bytes: n})
	if s.keep > 0 && len(s.rows) >= 2*s.keep+topKSlack {
		// A stable sort keeps arrival order among ties, so cutting to the
		// first keep rows is the cut a full sort would make.
		slices.SortStableFunc(s.rows, s.less)
		for _, cut := range s.rows[s.keep:] {
			s.r.uncharge(cut.bytes)
		}
		clear(s.rows[s.keep:])
		s.rows = s.rows[:s.keep]
	}
	return true
}

func (s *sortSink) done() {
	slices.SortStableFunc(s.rows, s.less)
	for _, sr := range s.rows {
		s.r.tick()
		if !s.next.push(sr.row) {
			break
		}
	}
	s.next.done()
}

// limitStage is SKIP and LIMIT.
type limitStage struct{ skip, limit *cexpr }

type limitSink struct {
	skip, limit int64
	seen        int64
	next        sink
}

func (s *limitStage) open(r *runner, next sink) sink {
	ls := &limitSink{limit: -1, next: next}
	if s.skip != nil {
		ls.skip = countValue(s.skip.eval(r, nil), "SKIP")
	}
	if s.limit != nil {
		ls.limit = countValue(s.limit.eval(r, nil), "LIMIT")
	}
	return ls
}

func countValue(v any, clause string) int64 {
	n, ok := v.(int64)
	if i32, is32 := v.(int32); is32 {
		n, ok = int64(i32), true
	}
	if !ok || n < 0 {
		fail(ClassRuntime, "Runtime exception: The number of rows to %s must be a non-negative integer.", clause)
	}
	return n
}

func (s *limitSink) push(row []any) bool {
	if s.limit == 0 {
		return false
	}
	s.seen++
	if s.seen <= s.skip {
		return true
	}
	if s.limit > 0 && s.seen-s.skip > s.limit {
		return false
	}
	if !s.next.push(row) {
		return false
	}
	return s.limit < 0 || s.seen-s.skip < s.limit
}

func (s *limitSink) done() { s.next.done() }

// aggStage groups rows by the key items and computes the aggregates per
// group, then evaluates the remaining items over each group's first row
// with the aggregate results in place.
type aggStage struct {
	keys []projItem
	aggs []*aggSpec
	post []projItem
}

type aggGroup struct {
	row    []any
	states []aggState
}

type aggState struct {
	count int64
	seen  map[string]bool
	list  []any
	depth int // the deepest collected value's
	isum  *big.Int
	fsum  float64
	best  any
	// bestBytes is best's size, held while it is best.
	bestBytes int64
}

type aggSink struct {
	r      *runner
	st     *aggStage
	groups []*aggGroup
	index  map[string]*aggGroup
	next   sink
	kv     []any
}

func (s *aggStage) open(r *runner, next sink) sink {
	return &aggSink{r: r, st: s, index: map[string]*aggGroup{}, next: next, kv: make([]any, len(s.keys))}
}

func (s *aggSink) push(row []any) bool {
	s.r.tick()
	m := s.r.mark()
	defer s.r.releaseTo(m)
	for i, k := range s.st.keys {
		s.kv[i] = k.e.eval(s.r, row)
	}
	key := s.r.keyOf(s.kv)
	g, ok := s.index[key]
	if !ok {
		s.r.charge(int64(len(key)) + entryBytes*int64(len(s.st.aggs)))
		s.r.keepRow(row)
		g = &aggGroup{row: slices.Clone(row), states: make([]aggState, len(s.st.aggs))}
		s.index[key] = g
		s.groups = append(s.groups, g)
	}
	for i, a := range s.st.aggs {
		g.states[i].add(s.r, a, row)
	}
	return true
}

func (st *aggState) add(r *runner, a *aggSpec, row []any) {
	if a.star {
		st.count++
		return
	}
	v := a.arg.eval(r, row)
	if v == nil {
		return
	}
	if a.distinct {
		if st.seen == nil {
			st.seen = map[string]bool{}
		}
		k := r.keyOf([]any{v})
		if st.seen[k] {
			return
		}
		r.charge(int64(len(k)) + entryBytes)
		st.seen[k] = true
	}
	st.count++
	switch a.fn {
	case "COLLECT", "PERCENTILECONT", "PERCENTILEDISC":
		// A collected value is held in its slot, in a list that grows by
		// doubling.
		r.charge(2*slotBytes + r.valueBytes(v, r.room()))
		st.depth = max(st.depth, depthOf(v))
		checkDepth(st.depth + 1)
		st.list = append(st.list, v)
	case "SUM", "AVG":
		if k := kindOf(v); k == tDouble || k == tFloat {
			st.fsum += toFloat(v)
		} else {
			if st.isum == nil {
				st.isum = new(big.Int)
			}
			st.isum.Add(st.isum, toBig(v))
			st.fsum += toFloat(v)
		}
	case "MIN", "MAX":
		if st.best == nil {
			st.keepBest(r, v)
			return
		}
		c, ok := r.compareValues(v, st.best)
		if ok && ((a.fn == "MIN" && c < 0) || (a.fn == "MAX" && c > 0)) {
			st.keepBest(r, v)
		}
	}
}

// keepBest makes v MIN's or MAX's value so far, holding its size in place
// of the value it replaces.
func (st *aggState) keepBest(r *runner, v any) {
	r.uncharge(st.bestBytes)
	st.bestBytes = r.valueBytes(v, r.room())
	r.charge(st.bestBytes)
	st.best = v
}

func (st *aggState) result(r *runner, a *aggSpec) any {
	switch a.fn {
	case "COUNT":
		return st.count
	case "COLLECT":
		if st.list == nil {
			return emptyList()
		}
		return subList(st.list, st.depth+1)
	case "SUM":
		switch {
		case st.count == 0:
			return nil
		case st.isum != nil && a.arg.k != tDouble && a.arg.k != tFloat:
			return st.isum
		}
		return st.fsum
	case "AVG":
		if st.count == 0 {
			return nil
		}
		return st.fsum / float64(st.count)
	case "PERCENTILECONT", "PERCENTILEDISC":
		return percentileOf(r, st.list, a.frac, a.fn == "PERCENTILECONT")
	}
	return st.best
}

func (s *aggSink) done() {
	// With no grouping keys an aggregate over no rows is still one row
	// (count 0, collect [], the others NULL), as in the graph engine.
	if len(s.groups) == 0 && len(s.st.keys) == 0 {
		s.groups = append(s.groups, &aggGroup{row: make([]any, s.r.nslots), states: make([]aggState, len(s.st.aggs))})
	}
	for _, g := range s.groups {
		s.r.tick()
		if !s.emit(g) {
			break
		}
	}
	s.next.done()
}

// emit evaluates a group's items and passes its row on.
func (s *aggSink) emit(g *aggGroup) bool {
	m := s.r.mark()
	defer s.r.releaseTo(m)
	for i, a := range s.st.aggs {
		g.row[a.slot] = g.states[i].result(s.r, a)
	}
	for _, k := range s.st.keys {
		g.row[k.slot] = k.e.eval(s.r, g.row)
	}
	for _, p := range s.st.post {
		g.row[p.slot] = p.e.eval(s.r, g.row)
	}
	return s.next.push(g.row)
}
