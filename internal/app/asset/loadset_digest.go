package asset

import (
	"crypto/sha256"
	"encoding/binary"
	"sort"
)

// loadSetDigest fingerprints the rows one load-set writer writes, so the writer
// can tell a restamp (identical rows, new liveness stamps) from a change.
//
// It is order-independent: producers emit rows in map and page order, and an
// order-dependent digest would report a change on every run. Rows combine by
// wrapping addition of two independent 64-bit halves of a SHA-256, with the row
// count appended, so neither a reordering nor a duplicated row cancels.
//
// It covers MORE than the graph loads (every edge property, every hashed asset
// field), never less: a digest that ignored a loaded column would call a real
// change a restamp. Liveness stamps are the one thing left out, by design.
type loadSetDigest struct {
	lo, hi, rows uint64
	buf          []byte
}

const (
	loadSetRowAsset byte = iota + 1
	loadSetRowEdge
	loadSetRowAnnotation
)

func (d *loadSetDigest) field(s string) {
	d.buf = binary.AppendUvarint(d.buf, uint64(len(s)))
	d.buf = append(d.buf, s...)
}

func (d *loadSetDigest) fieldMap(m map[string]string) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	d.buf = binary.AppendUvarint(d.buf, uint64(len(keys)))
	for _, k := range keys {
		d.field(k)
		d.field(m[k])
	}
}

func (d *loadSetDigest) commit() {
	sum := sha256.Sum256(d.buf)
	d.lo += binary.LittleEndian.Uint64(sum[:8])
	d.hi += binary.LittleEndian.Uint64(sum[8:16])
	d.rows++
}

// addAsset hashes what ContentHash hashes: every stored column except the
// observation timestamps, which a restamp advances by definition.
func (d *loadSetDigest) addAsset(a Asset) {
	d.buf = append(d.buf[:0], loadSetRowAsset)
	d.field(a.ID)
	d.field(contentHashInput(a))
	d.commit()
}

func (d *loadSetDigest) addEdge(e Edge) {
	d.buf = append(d.buf[:0], loadSetRowEdge)
	for _, s := range []string{e.SrcID, e.SrcType, e.DstID, e.DstType, e.EdgeType} {
		d.field(s)
	}
	d.fieldMap(e.Properties)
	d.commit()
}

func (d *loadSetDigest) addAnnotation(a Annotation) {
	d.buf = append(d.buf[:0], loadSetRowAnnotation)
	for _, s := range []string{a.ID, a.Source, a.InputKey} {
		d.field(s)
	}
	d.fieldMap(a.Metadata)
	d.commit()
}

func (d *loadSetDigest) add(assets []Asset, edges []Edge) {
	for _, a := range assets {
		d.addAsset(a)
	}
	for _, e := range edges {
		d.addEdge(e)
	}
}

func (d *loadSetDigest) sum() []byte {
	out := make([]byte, 0, 24)
	out = binary.LittleEndian.AppendUint64(out, d.lo)
	out = binary.LittleEndian.AppendUint64(out, d.hi)
	return binary.LittleEndian.AppendUint64(out, d.rows)
}
