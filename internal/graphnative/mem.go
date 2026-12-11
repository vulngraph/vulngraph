package graphnative

import "sync/atomic"

// MemPool is the working memory every run of an engine shares, as the graph engine's
// buffer pool is shared by its connections: rows held for a sort, groups
// and collect() lists of an aggregation, DISTINCT and UNION sets, and the
// result. A run that would take it past its limit fails with the graph engine's
// buffer-pool-full message, so N concurrent queries fit together.
type MemPool struct {
	limit int64
	used  atomic.Int64
}

// NewMemPool makes a pool of limit bytes.
func NewMemPool(limit int64) *MemPool { return &MemPool{limit: limit} }

// Used is the memory held by running queries.
func (p *MemPool) Used() int64 { return p.used.Load() }

// Estimated costs of held values; a row slot is an interface value.
const (
	slotBytes  = 16
	entryBytes = 48 // a map entry or slice header beside its contents
)

// charge holds n more bytes for the rest of the run.
func (r *runner) charge(n int) {
	if r == nil || r.pool == nil {
		return
	}
	r.held += int64(n)
	if r.pool.used.Add(int64(n)) > r.pool.limit {
		fail(ClassRuntime, bufferFullMessage)
	}
}

// checkTransient refuses one short-lived allocation of n bytes that would
// not fit beside what the pool holds, without holding it.
func (r *runner) checkTransient(n int) {
	if r == nil || r.pool == nil {
		return
	}
	if r.pool.used.Load()+int64(n) > r.pool.limit {
		fail(ClassRuntime, bufferFullMessage)
	}
}

// release returns everything the run held.
func (r *runner) release() {
	if r.pool != nil && r.held > 0 {
		r.pool.used.Add(-r.held)
		r.held = 0
	}
}
