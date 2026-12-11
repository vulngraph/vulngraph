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
	v := s.st.e.eval(s.r, row)
	list, _ := v.([]any)
	for _, e := range list {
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
	slots []int
	seen  map[string]bool
	next  sink
	vals  []any
}

func (s *distinctStage) open(_ *runner, next sink) sink {
	return &distinctSink{slots: s.slots, seen: map[string]bool{}, next: next, vals: make([]any, len(s.slots))}
}

func (s *distinctSink) push(row []any) bool {
	for i, sl := range s.slots {
		s.vals[i] = row[sl]
	}
	k := rowKey(s.vals)
	if s.seen[k] {
		return true
	}
	s.seen[k] = true
	return s.next.push(row)
}

func (s *distinctSink) done() { s.next.done() }

// sortKey is one ORDER BY key.
type sortKey struct {
	e    *cexpr
	desc bool
}

// sortStage sorts every row it receives, then passes them on.
type sortStage struct{ keys []sortKey }

type sortedRow struct {
	row  []any
	keys []any
}

type sortSink struct {
	r    *runner
	keys []sortKey
	rows []sortedRow
	next sink
}

func (s *sortStage) open(r *runner, next sink) sink { return &sortSink{r: r, keys: s.keys, next: next} }

func (s *sortSink) push(row []any) bool {
	s.r.tick()
	kv := make([]any, len(s.keys))
	for i, k := range s.keys {
		kv[i] = k.e.eval(s.r, row)
	}
	s.rows = append(s.rows, sortedRow{row: slices.Clone(row), keys: kv})
	return true
}

func (s *sortSink) done() {
	slices.SortStableFunc(s.rows, func(a, b sortedRow) int {
		for i, k := range s.keys {
			c := sortCompare(a.keys[i], b.keys[i])
			if k.desc {
				c = -c
			}
			if c != 0 {
				return c
			}
		}
		return 0
	})
	for _, sr := range s.rows {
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
	isum  *big.Int
	fsum  float64
	best  any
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
	for i, k := range s.st.keys {
		s.kv[i] = k.e.eval(s.r, row)
	}
	key := rowKey(s.kv)
	g, ok := s.index[key]
	if !ok {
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
		k := rowKey([]any{v})
		if st.seen[k] {
			return
		}
		st.seen[k] = true
	}
	st.count++
	switch a.fn {
	case "COLLECT":
		st.list = append(st.list, v)
	case "SUM", "AVG":
		if f, ok := v.(float64); ok {
			st.fsum += f
		} else {
			if st.isum == nil {
				st.isum = new(big.Int)
			}
			st.isum.Add(st.isum, toBig(v))
			st.fsum += toFloat(v)
		}
	case "MIN", "MAX":
		if st.best == nil {
			st.best = v
			return
		}
		c, ok := compareValues(v, st.best)
		if ok && ((a.fn == "MIN" && c < 0) || (a.fn == "MAX" && c > 0)) {
			st.best = v
		}
	}
}

func (st *aggState) result(a *aggSpec) any {
	switch a.fn {
	case "COUNT":
		return st.count
	case "COLLECT":
		if st.list == nil {
			return []any{}
		}
		return st.list
	case "SUM":
		switch {
		case st.count == 0:
			return nil
		case st.isum != nil && a.arg.k != tDouble:
			return st.isum
		}
		return st.fsum
	case "AVG":
		if st.count == 0 {
			return nil
		}
		return st.fsum / float64(st.count)
	}
	return st.best
}

func (s *aggSink) done() {
	// With no grouping keys an aggregate over no rows is still one row
	// (count 0, collect [], the others NULL), as in Ladybug.
	if len(s.groups) == 0 && len(s.st.keys) == 0 {
		s.groups = append(s.groups, &aggGroup{row: make([]any, s.r.nslots), states: make([]aggState, len(s.st.aggs))})
	}
	for _, g := range s.groups {
		for i, a := range s.st.aggs {
			g.row[a.slot] = g.states[i].result(a)
		}
		for _, k := range s.st.keys {
			g.row[k.slot] = k.e.eval(s.r, g.row)
		}
		for _, p := range s.st.post {
			g.row[p.slot] = p.e.eval(s.r, g.row)
		}
		if !s.next.push(g.row) {
			break
		}
	}
	s.next.done()
}
