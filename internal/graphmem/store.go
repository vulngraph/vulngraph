package graphmem

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

// ErrNoSnapshot is returned by a refresh before any snapshot is published.
var ErrNoSnapshot = errors.New("graphmem: no snapshot published")

// ErrPublished is returned when a snapshot is published twice.
var ErrPublished = errors.New("graphmem: snapshot already published")

// Store serves the current Snapshot. Readers call Current and keep using
// what they got for as long as they need a consistent view; writers publish
// whole snapshots (a rebuild) or apply column updates (a refresh), and each
// publication is a new generation.
type Store struct {
	mu  sync.Mutex // serialises writers; readers never take it
	gen uint64     // last generation published, under mu
	cur atomic.Pointer[Snapshot]
}

// Current is the latest published snapshot, nil before the first Publish.
func (st *Store) Current() *Snapshot { return st.cur.Load() }

// Generation is the latest published generation, 0 before the first Publish.
func (st *Store) Generation() uint64 {
	if s := st.cur.Load(); s != nil {
		return s.gen
	}
	return 0
}

// Publish makes a freshly built snapshot current and returns its generation.
func (st *Store) Publish(s *Snapshot) (uint64, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if s.gen != 0 {
		return 0, fmt.Errorf("%w: generation %d", ErrPublished, s.gen)
	}
	return st.publishLocked(s), nil
}

func (st *Store) publishLocked(s *Snapshot) uint64 {
	st.gen++
	s.gen = st.gen
	st.cur.Store(s)
	return s.gen
}

// NodeUpdate is one node's new values for an UpdateBatch's columns.
type NodeUpdate struct {
	ID     string
	Values []Value
}

// UpdateBatch sets Cols on the label's nodes named in Rows: graphstore's
// `UNWIND $rows AS r MATCH (n:Label {id: r.id}) SET n.col = r.col, ...`
// (score_refresh.go, signal_refresh.go). Values are Cypher parameter values,
// not COPY values: an empty string is stored as the empty string.
type UpdateBatch struct {
	Label string
	Cols  []string
	Rows  []NodeUpdate
}

// UpdateResult reports what a refresh did.
type UpdateResult struct {
	Generation uint64 // the generation now current
	Updated    int    // rows applied
	// Missing counts rows whose id is not on the label. The UNWIND MATCH
	// these updates replace skips such a row without a word; it is counted
	// here so the caller can decide whether that is expected.
	Missing int
}

// ApplyUpdates applies every batch to a copy of the current snapshot and
// publishes it as one new generation: a reader sees all of the batches or
// none of them. Only the touched columns are copied; everything else is
// shared with the previous generation, which stays valid for its readers.
// Rows apply in order, so a repeated id ends with its last values. A batch
// that names an unknown label or column, the id column, or carries a value
// of the wrong type fails the whole call before anything is published. When
// no row matches a node, nothing is published and the generation does not
// move.
func (st *Store) ApplyUpdates(batches []UpdateBatch) (UpdateResult, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	cur := st.cur.Load()
	if cur == nil {
		return UpdateResult{}, ErrNoSnapshot
	}
	next, res, err := cur.withUpdates(batches)
	if err != nil {
		return UpdateResult{}, err
	}
	if res.Updated == 0 {
		res.Generation = cur.gen
		return res, nil
	}
	res.Generation = st.publishLocked(next)
	return res, nil
}

type resolvedBatch struct {
	label LabelID
	cols  []int
	rows  []NodeUpdate
}

func resolveBatch(b UpdateBatch) (resolvedBatch, error) {
	lid, ok := registry.labelIx[b.Label]
	if !ok {
		return resolvedBatch{}, fmt.Errorf("%w: %q", ErrUnknownLabel, b.Label)
	}
	ls := &registry.labels[lid]
	rb := resolvedBatch{label: lid, cols: make([]int, len(b.Cols)), rows: b.Rows}
	seen := map[int]bool{}
	for j, name := range b.Cols {
		i, ok := ls.propIx[name]
		if !ok {
			return resolvedBatch{}, fmt.Errorf("%w: %s.%s", ErrUnknownProp, b.Label, name)
		}
		if i == 0 {
			return resolvedBatch{}, fmt.Errorf("%w: %s: a refresh cannot set the id", ErrBadRow, b.Label)
		}
		if seen[i] {
			return resolvedBatch{}, fmt.Errorf("%w: %s.%s named twice", ErrBadRow, b.Label, name)
		}
		seen[i] = true
		rb.cols[j] = i
	}
	for _, r := range b.Rows {
		if len(r.Values) != len(b.Cols) {
			return resolvedBatch{}, fmt.Errorf("%w: %s id %q: %d values for %d columns", ErrBadRow, b.Label, r.ID, len(r.Values), len(b.Cols))
		}
		for j, v := range r.Values {
			if err := checkKind(b.Label, ls.props[rb.cols[j]], v); err != nil {
				return resolvedBatch{}, fmt.Errorf("%w: %w", ErrBadRow, err)
			}
		}
	}
	return rb, nil
}

// withUpdates returns a new unpublished snapshot with the batches applied.
// s itself is not modified.
func (s *Snapshot) withUpdates(batches []UpdateBatch) (*Snapshot, UpdateResult, error) {
	resolved := make([]resolvedBatch, 0, len(batches))
	for _, b := range batches {
		rb, err := resolveBatch(b)
		if err != nil {
			return nil, UpdateResult{}, err
		}
		resolved = append(resolved, rb)
	}

	next := &Snapshot{nodes: append([]*nodeTable(nil), s.nodes...), rels: s.rels}
	copied := map[LabelID]bool{}
	written := map[*column]bool{}
	var res UpdateResult
	for _, rb := range resolved {
		old := s.nodes[rb.label]
		t := next.nodes[rb.label]
		if !copied[rb.label] {
			t = &nodeTable{ids: old.ids, index: old.index, cols: append([]*column(nil), old.cols...)}
			next.nodes[rb.label] = t
			copied[rb.label] = true
		}
		for _, ci := range rb.cols {
			if !written[t.cols[ci]] {
				t.cols[ci] = old.cols[ci].cloneForWrite()
				written[t.cols[ci]] = true
			}
		}
		for _, r := range rb.rows {
			row, ok := t.index[r.ID]
			if !ok {
				res.Missing++
				continue
			}
			for j, ci := range rb.cols {
				t.cols[ci].set(int(row), r.Values[j])
			}
			res.Updated++
		}
	}
	for c := range written {
		c.freeze()
	}
	return next, res, nil
}
