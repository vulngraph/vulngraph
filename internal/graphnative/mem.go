package graphnative

import (
	"math"
	"math/big"
	"sync/atomic"
	"unsafe"

	"github.com/vulngraph/vulngraph/internal/app/explore"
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

// Sizes the pool charges, of the types values are made of. A slot (a list
// item, a row column) is an interface; a value that is not a pointer is
// boxed beside its slot: a string's header, a number's word, a node's ref.
const (
	slotBytes      = int64(unsafe.Sizeof(any(nil)))
	stringBytes    = int64(unsafe.Sizeof(""))
	sliceBytes     = int64(unsafe.Sizeof([]any(nil)))
	wordBytes      = int64(unsafe.Sizeof(uintptr(0)))
	listBoxBytes   = int64(unsafe.Sizeof(listVal{}))
	structBoxBytes = int64(unsafe.Sizeof(structVal{}))
	pathBoxBytes   = int64(unsafe.Sizeof(pathVal{}))
	nodeBytes      = int64(unsafe.Sizeof(nodeRef{}))
	relBytes       = int64(unsafe.Sizeof(relRef{}))
	idBytes        = int64(unsafe.Sizeof(explore.ElementID{}))
	intervalBytes  = int64(unsafe.Sizeof(intervalVal{}))
	bigBytes       = int64(unsafe.Sizeof(big.Int{}))
	// entryBytes is a map[string]… entry: the key's header, the value and
	// the table's slack at half load. The key's bytes are charged apart.
	entryBytes = 2 * (stringBytes + wordBytes)
	// rowBytes is a held row's slice header, and its header in the result
	// slice that holds it, which grows by doubling.
	rowBytes = 3 * sliceBytes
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
		fail(ClassResourceLimit, bufferFullMessage)
	}
}

// chargeValue charges v's size as produced scratch.
func (r *runner) chargeValue(v any) {
	switch v.(type) {
	case string, *listVal, *structVal, *pathVal, *big.Int:
		r.alloc(r.valueBytes(v, r.room()))
	}
}

// holdRow holds a row's slots and values for the rest of the run, and
// returns what it charged.
func (r *runner) holdRow(vals []any) int64 {
	n := rowBytes + slotBytes*int64(len(vals))
	for _, v := range vals {
		n += r.valueBytes(v, r.room()-n)
	}
	r.charge(n)
	return n
}

// keepRow holds a row for the rest of the run, as holdRow, but charges a
// list or struct it shares with a row kept before only once: an
// aggregation's groups and a result's rows often all point at one list
// (WITH collect(x) AS xs UNWIND xs AS x … count(*)), which is in memory
// once. Rows released before the run ends (a top-k sort's) use holdRow.
func (r *runner) keepRow(vals []any) int64 {
	n := rowBytes + slotBytes*int64(len(vals))
	for _, v := range vals {
		switch v.(type) {
		case *listVal, *structVal:
			if r.kept[v] {
				continue
			}
			if r.kept == nil {
				r.kept = map[any]bool{}
			}
			r.kept[v] = true
			n += entryBytes
		}
		n += r.valueBytes(v, r.room()-n)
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

// releaseWorking returns what the run charged but its result rows, and
// returns what they hold: the rows stay charged until they are converted
// or closed (Rows.Close).
func (r *runner) releaseWorking() int64 {
	if r.pool == nil {
		return 0
	}
	kept := r.result
	r.pool.used.Add(-(r.held - kept + r.scratch))
	r.held, r.scratch = 0, 0
	return kept
}

// keyOf is rowKey(vals), refused before it is built when it would not fit:
// a key is as large as the values it encodes.
func (r *runner) keyOf(vals []any) string {
	n := int64(len(vals))
	for _, v := range vals {
		n += r.valueBytes(v, r.room()-n)
	}
	r.checkTransient(n)
	return r.rowKey(vals)
}

// valueBytes is the memory v holds beyond its own slot: a scalar's box, a
// string's header and bytes, a list's or struct's slots and, recursively,
// their values. A part shared between values counts each time it appears.
// The walk stops once the total passes limit, so its cost is bounded by
// the pool, and it ticks once an item.
func (r *runner) valueBytes(v any, limit int64) int64 { return r.sizeAt(v, limit, 1) }

// sizeAt is valueBytes of a value depth levels into the one walked.
func (r *runner) sizeAt(v any, limit int64, depth int) int64 {
	switch x := v.(type) {
	case nil, bool:
		return 0 // never boxed
	case string:
		return stringBytes + int64(len(x))
	case *listVal:
		checkDepth(depth)
		return r.itemsBytes(listBoxBytes, x.items, limit, depth)
	case *structVal:
		checkDepth(depth)
		return r.itemsBytes(structBoxBytes, x.vals, limit, depth)
	case *pathVal:
		return pathBoxBytes + nodeBytes*int64(len(x.nodes)) + relBytes*int64(len(x.rels))
	case *big.Int:
		return bigBytes + wordBytes*int64(len(x.Bits()))
	case nodeRef:
		return nodeBytes
	case relRef:
		return relBytes
	case explore.ElementID:
		return idBytes
	case intervalVal:
		return intervalBytes
	}
	return wordBytes // a boxed number, date or timestamp
}

// itemsBytes is a list's or struct's box, its slots and their values.
func (r *runner) itemsBytes(box int64, items []any, limit int64, depth int) int64 {
	n := box + slotBytes*int64(len(items))
	for _, e := range items {
		if n > limit {
			break
		}
		r.tick()
		n += r.sizeAt(e, limit-n, depth+1)
	}
	return n
}

// slotsBytes is the size of a new list of n slots, before its items.
func slotsBytes(n int) int64 { return listBoxBytes + slotBytes*int64(n) }

// stringsBytes is the size of a new list of n strings of total bytes.
func stringsBytes(n int, bytes int64) int64 { return slotsBytes(n) + stringBytes*int64(n) + bytes }

// foldBudget is the panic a bind-time fold raises when the constant it
// evaluates outgrows foldBytes: the fold is dropped, and the expression is
// evaluated, and bounded, at run time.
type foldBudget struct{}

// foldBytes bounds what folding one constant expression may build.
const foldBytes = 1 << 20
