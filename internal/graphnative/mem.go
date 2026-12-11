package graphnative

import (
	"math"
	"math/big"
	"sync/atomic"
)

// MemPool is the working memory every run of an engine shares, as the graph
// engine's buffer pool is shared by its connections. A run charges it for
// every value it produces, by the value's actual size, and for every row it
// holds; a run that would take it past its limit fails with the graph
// engine's buffer-pool-full message, so N concurrent queries fit together.
type MemPool struct {
	limit int64
	used  atomic.Int64
}

// NewMemPool makes a pool of limit bytes.
func NewMemPool(limit int64) *MemPool { return &MemPool{limit: limit} }

// Used is the memory held by running queries.
func (p *MemPool) Used() int64 { return p.used.Load() }

// Sizes the pool charges: a row slot is an interface value, a list or
// string header sits beside its contents.
const (
	slotBytes   = 16
	headerBytes = 24
	entryBytes  = 48 // a map entry or slice header beside its contents
)

// largeAlloc is the size from which an allocation checks the query's
// deadline and context itself, rather than at the next tickEvery.
const largeAlloc = 64 << 10

// A run's charges are of two lifetimes. held is what the run keeps until
// it ends: rows a sort, an aggregation, DISTINCT or the result holds.
// scratch is what expressions produce: strings, lists and structs, charged
// as each is built. A stage marks scratch before it evaluates a row's
// expressions and releases back to the mark once the row has passed
// downstream, where whatever it kept was charged again as held. Inside one
// expression evaluation nothing is released, so the total an expression
// builds, garbage included, stays under the pool.

// charge holds n more bytes for the rest of the run.
func (r *runner) charge(n int64) {
	if r == nil || r.pool == nil {
		return
	}
	r.checkFits(n)
	r.held += n
	r.pool.used.Add(n)
}

// uncharge returns n held bytes the run no longer keeps.
func (r *runner) uncharge(n int64) {
	if r == nil || r.pool == nil {
		return
	}
	r.held -= n
	r.pool.used.Add(-n)
}

// alloc charges n bytes an expression is about to build, before it builds
// them, and stops the query when its deadline passed.
func (r *runner) alloc(n int64) {
	if r == nil {
		return
	}
	r.checkTransient(n)
	if r.pool != nil {
		r.scratch += n
		r.pool.used.Add(n)
	}
}

// checkTransient refuses an allocation of n bytes that would not fit
// beside what the pool holds, without charging it, and stops the query
// when its deadline passed: every allocating operation calls it (or alloc)
// before it allocates.
func (r *runner) checkTransient(n int64) {
	if r == nil {
		return
	}
	if n >= largeAlloc {
		r.checkInterrupt()
	} else {
		r.tick()
	}
	r.checkFits(n)
}

// checkFits fails the query when n more bytes would not fit in the pool.
func (r *runner) checkFits(n int64) {
	if r.pool == nil {
		return
	}
	if n < 0 || n > r.pool.limit-r.pool.used.Load() {
		if r.folding {
			panic(foldBudget{})
		}
		fail(ClassRuntime, bufferFullMessage)
	}
}

// chargeValue charges v's size as produced scratch.
func (r *runner) chargeValue(v any) {
	switch v.(type) {
	case string, []any, *structVal, *pathVal, *big.Int:
		r.alloc(valueBytes(v, r.room()))
	}
}

// holdRow holds a row's slots and values for the rest of the run, and
// returns what it charged.
func (r *runner) holdRow(vals []any) int64 {
	n := int64(entryBytes + slotBytes*len(vals))
	for _, v := range vals {
		n += valueBytes(v, r.room()-n)
	}
	r.charge(n)
	return n
}

// room is how many bytes the pool has left, the bound of a size walk.
func (r *runner) room() int64 {
	if r == nil || r.pool == nil {
		return math.MaxInt64
	}
	return r.pool.limit - r.pool.used.Load()
}

// mark is the scratch charged so far; releaseTo(mark) returns what was
// charged since.
func (r *runner) mark() int64 {
	if r == nil {
		return 0
	}
	return r.scratch
}

func (r *runner) releaseTo(m int64) {
	if r == nil || r.pool == nil || r.scratch <= m {
		return
	}
	r.pool.used.Add(m - r.scratch)
	r.scratch = m
}

// release returns everything the run charged.
func (r *runner) release() {
	if r.pool != nil {
		r.pool.used.Add(-(r.held + r.scratch))
		r.held, r.scratch = 0, 0
	}
}

// keyOf is rowKey(vals), refused before it is built when it would not fit:
// a key is as large as the values it encodes.
func (r *runner) keyOf(vals []any) string {
	n := int64(len(vals))
	for _, v := range vals {
		n += valueBytes(v, r.room()-n)
	}
	r.checkTransient(n)
	return rowKey(vals)
}

// valueBytes is the memory v holds beyond its own slot: a string's bytes,
// a list's or struct's slots and, recursively, their values. A part
// shared between values counts each time it appears. The walk stops once
// the total passes limit, so its cost is bounded by the pool.
func valueBytes(v any, limit int64) int64 {
	switch x := v.(type) {
	case string:
		return int64(len(x))
	case []any:
		return listBytes(x, limit)
	case *structVal:
		return entryBytes + listBytes(x.vals, limit)
	case *pathVal:
		return 2*headerBytes + slotBytes*int64(len(x.nodes)+len(x.rels))
	case *big.Int:
		return entryBytes + 8*int64(len(x.Bits()))
	}
	return 0
}

func listBytes(l []any, limit int64) int64 {
	n := headerBytes + slotBytes*int64(len(l))
	for _, e := range l {
		if n > limit {
			break
		}
		n += valueBytes(e, limit-n)
	}
	return n
}

// slotsBytes is the size of a new list of n slots.
func slotsBytes(n int) int64 { return headerBytes + slotBytes*int64(n) }

// foldBudget is the panic a bind-time fold raises when the constant it
// evaluates outgrows foldBytes: the fold is dropped, and the expression is
// evaluated, and bounded, at run time.
type foldBudget struct{}

// foldBytes bounds what folding one constant expression may build.
const foldBytes = 1 << 20
