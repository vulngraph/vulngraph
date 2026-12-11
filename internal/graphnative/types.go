package graphnative

import (
	"fmt"
	"math/big"
)

// kind is a dialect logical type, as far as the executor needs one: to refuse
// what the graph engine's binder refuses, to name implicit casts in column names, and
// to pick result types.
type kind uint8

const (
	tAny kind = iota // NULL literal or unknown
	tBool
	tInt32
	tInt64
	tInt128
	tDouble
	tString
	tNode
	tRel
	tRecRel // a path: the dialect's RECURSIVE_REL
	tList
	tStruct
	tID
	tDate
	tTimestamp
	tInterval
	tInt8
	tInt16
	tUInt8
	tUInt16
	tUInt32
	tUInt64
	tFloat
)

var kindNames = [...]string{
	tAny: "ANY", tBool: "BOOL", tInt32: "INT32", tInt64: "INT64", tInt128: "INT128",
	tDouble: "DOUBLE", tString: "STRING", tNode: "NODE", tRel: "REL", tRecRel: "RECURSIVE_REL",
	tList: "LIST", tStruct: "STRUCT", tID: "INTERNAL_ID",
	tDate: "DATE", tTimestamp: "TIMESTAMP", tInterval: "INTERVAL",
	tInt8: "INT8", tInt16: "INT16", tUInt8: "UINT8", tUInt16: "UINT16", tUInt32: "UINT32", tUInt64: "UINT64", tFloat: "FLOAT",
}

func (k kind) String() string { return kindNames[k] }

// integer reports whether k is an integer type.
func (k kind) integer() bool {
	switch k {
	case tInt8, tInt16, tInt32, tInt64, tInt128, tUInt8, tUInt16, tUInt32, tUInt64:
		return true
	}
	return false
}

func (k kind) numeric() bool { return k.integer() || k == tFloat || k == tDouble }

// rank orders the numeric types by what each implicitly widens to.
func (k kind) rank() int { return kindRanks[k] }

var kindRanks = [...]int{tInt8: 1, tUInt8: 1, tInt16: 2, tUInt16: 2, tInt32: 3, tUInt32: 3, tInt64: 4,
	tUInt64: 5, tInt128: 6, tFloat: 7, tDouble: 8}

func (k kind) temporal() bool { return k == tDate || k == tTimestamp || k == tInterval }

// numericJoin is the type two numeric operands are both cast to: the wider,
// with UINT64 and a signed type meeting in INT128 (measured: a uint64
// parameter + 1 casts both to INT128).
func numericJoin(a, b kind) kind {
	if a == b {
		return a
	}
	if a.rank() < b.rank() {
		a, b = b, a
	}
	if a == tUInt64 && b != tUInt8 && b != tUInt16 && b != tUInt32 {
		return tInt128
	}
	if a.rank() == b.rank() && a.integer() {
		// A signed and an unsigned type of one width meet in the next
		// signed width (measured: INT32 = UINT32 casts both to INT64).
		return map[int]kind{1: tInt16, 2: tInt32, 3: tInt64}[a.rank()]
	}
	return a
}

// colType is the kind a DDL column holds.
func colType(t string) kind {
	switch t {
	case "INT32":
		return tInt32
	case "DOUBLE":
		return tDouble
	}
	return tString
}

// nodeRef is a node value: its catalog table, its row in that table, and the
// property set it renders with (the union of the tables its pattern
// variable could bind to, as the graph engine renders it).
type nodeRef struct {
	t   int // catalog node table
	row uint32
	set int // propSets index
}

// relRef is a rel value, like nodeRef.
type relRef struct {
	t    int // catalog rel table
	edge uint32
	set  int // propSets index
}

// pathVal is a RECURSIVE_REL: a path variable p holds every node, a
// variable-length rel variable r only the nodes between its ends.
type pathVal struct {
	nodes []nodeRef
	rels  []relRef
}

// structVal is a STRUCT: a map literal, keys in literal order.
type structVal struct {
	keys  []string
	vals  []any
	depth int // as a list's (nest.go)
}

// kindOf is the runtime kind of a value.
func kindOf(v any) kind {
	switch v.(type) {
	case nil:
		return tAny
	case bool:
		return tBool
	case int32:
		return tInt32
	case int64:
		return tInt64
	case int8:
		return tInt8
	case int16:
		return tInt16
	case uint8:
		return tUInt8
	case uint16:
		return tUInt16
	case uint32:
		return tUInt32
	case uint64:
		return tUInt64
	case float32:
		return tFloat
	case *big.Int:
		return tInt128
	case float64:
		return tDouble
	case string:
		return tString
	case nodeRef:
		return tNode
	case relRef:
		return tRel
	case *pathVal:
		return tRecRel
	case *listVal:
		return tList
	case *structVal:
		return tStruct
	case dateVal:
		return tDate
	case tsVal:
		return tTimestamp
	case intervalVal:
		return tInterval
	}
	return tID
}

// paramValue normalises a caller's parameter to an executor value: a Go
// int is INT64 and a uint UINT64, and every sized type keeps its width.
func paramValue(v any) (any, error) { return paramAt(v, 1) }

// paramAt is paramValue for a value depth levels into a parameter, which
// nests no deeper than a built value may.
func paramAt(v any, depth int) (any, error) {
	switch n := v.(type) {
	case nil, bool, string, float64, int64, int32, int16, int8, uint8, uint16, uint32, uint64, float32:
		// The graph engine binds each Go width as its own type (measured: an int32
		// parameter is INT32, a uint64 one UINT64, a float32 one FLOAT).
		return n, nil
	case int:
		return int64(n), nil
	case uint:
		return uint64(n), nil
	case []string:
		out := make([]any, len(n))
		for i, s := range n {
			out[i] = s
		}
		return flatList(out), nil
	case []any:
		if depth > maxValueDepth {
			return nil, errTooDeep
		}
		out := make([]any, len(n))
		for i, e := range n {
			pv, err := paramAt(e, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = pv
		}
		return subList(out, innerDepth(out)+1), nil
	case map[string]any:
		if depth > maxValueDepth {
			return nil, errTooDeep
		}
		keys := sortedKeys(n)
		vals := make([]any, len(keys))
		for i, k := range keys {
			pv, err := paramAt(n[k], depth+1)
			if err != nil {
				return nil, err
			}
			vals[i] = pv
		}
		return &structVal{keys: keys, vals: vals, depth: innerDepth(vals) + 1}, nil
	}
	return nil, fmt.Errorf("unsupported parameter type %T", v)
}

// listElemKind is the element kind of a list value: the first non-NULL
// element's.
func listElemKind(l *listVal) kind {
	for _, e := range l.items {
		if e != nil {
			return kindOf(e)
		}
	}
	return tAny
}
