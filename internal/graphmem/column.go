package graphmem

import (
	"slices"
	"unsafe"
)

// column is one typed property column. Strings are dictionary-encoded (code 0
// is NULL, code c is dict[c-1]) so repeated values such as provider, region
// or type are stored once; ints and floats carry a NULL bitmap that stays nil
// while no row is NULL.
//
// A column in a published Snapshot is never written again: a refresh clones
// it first (cloneForWrite).
type column struct {
	kind   Kind
	n      int
	codes  []uint32
	dict   []string
	intern map[string]uint32 // only while the column is being written
	ints   []int32
	floats []float64
	nulls  []uint64
}

func newColumn(kind Kind) *column {
	c := &column{kind: kind}
	if kind == KindString {
		c.intern = map[string]uint32{}
	}
	return c
}

func (c *column) isNull(row int) bool {
	w := row >> 6
	return w < len(c.nulls) && c.nulls[w]&(1<<(uint(row)&63)) != 0
}

func (c *column) setNull(row int, null bool) {
	w := row >> 6
	if !null {
		if w < len(c.nulls) {
			c.nulls[w] &^= 1 << (uint(row) & 63)
		}
		return
	}
	for len(c.nulls) <= w {
		c.nulls = append(c.nulls, 0)
	}
	c.nulls[w] |= 1 << (uint(row) & 63)
}

func (c *column) code(s string) uint32 {
	if code, ok := c.intern[s]; ok {
		return code
	}
	c.dict = append(c.dict, s)
	code := uint32(len(c.dict)) //nolint:gosec // a column holds far fewer than 2^32 distinct values
	c.intern[s] = code
	return code
}

// appendValue adds one row. The caller has type-checked v.
func (c *column) appendValue(v Value) {
	row := c.n
	c.n++
	switch c.kind {
	case KindString:
		if v.Kind == KindNull {
			c.codes = append(c.codes, 0)
		} else {
			c.codes = append(c.codes, c.code(v.S))
		}
		return
	case KindInt:
		c.ints = append(c.ints, v.I)
	case KindFloat:
		c.floats = append(c.floats, v.F)
	}
	if v.Kind == KindNull {
		c.setNull(row, true)
	}
}

// set overwrites one existing row. The caller has type-checked v and the
// column is writable (being built, or cloned for a refresh).
func (c *column) set(row int, v Value) {
	switch c.kind {
	case KindString:
		if v.Kind == KindNull {
			c.codes[row] = 0
		} else {
			c.codes[row] = c.code(v.S)
		}
		return
	case KindInt:
		c.ints[row] = v.I
	case KindFloat:
		c.floats[row] = v.F
	}
	c.setNull(row, v.Kind == KindNull)
}

func (c *column) get(row int) Value {
	switch c.kind {
	case KindString:
		code := c.codes[row]
		if code == 0 {
			return Null()
		}
		return Str(c.dict[code-1])
	case KindInt:
		if c.isNull(row) {
			return Null()
		}
		return Int(c.ints[row])
	case KindFloat:
		if c.isNull(row) {
			return Null()
		}
		return Float(c.floats[row])
	}
	return Null()
}

// freeze drops the write-time intern map and trims spare capacity.
func (c *column) freeze() {
	c.intern = nil
	c.codes = slices.Clip(c.codes)
	c.dict = slices.Clip(c.dict)
	c.ints = slices.Clip(c.ints)
	c.floats = slices.Clip(c.floats)
	c.nulls = slices.Clip(c.nulls)
}

// cloneForWrite returns a writable copy of a frozen column. Row data is
// copied; the dictionary is shared with the original and clipped, so any new
// string appends to a fresh array and the original never sees it.
func (c *column) cloneForWrite() *column {
	out := &column{
		kind:   c.kind,
		n:      c.n,
		codes:  slices.Clone(c.codes),
		dict:   slices.Clip(c.dict),
		ints:   slices.Clone(c.ints),
		floats: slices.Clone(c.floats),
		nulls:  slices.Clone(c.nulls),
	}
	if c.kind == KindString {
		out.intern = make(map[string]uint32, len(c.dict))
		for i, s := range c.dict {
			out.intern[s] = uint32(i + 1) //nolint:gosec // see code()
		}
	}
	return out
}

// bytes approximates the column's heap footprint.
func (c *column) bytes() int64 {
	n := int64(cap(c.codes))*4 + int64(cap(c.ints))*4 + int64(cap(c.floats))*8 + int64(cap(c.nulls))*8
	n += int64(cap(c.dict)) * int64(unsafe.Sizeof(""))
	for _, s := range c.dict {
		n += int64(len(s))
	}
	return n
}
