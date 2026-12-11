package graphnative

import (
	"fmt"
	"math/big"
)

// kind is a Kùzu logical type, as far as the executor needs one: to refuse
// what Ladybug's binder refuses, to name implicit casts in column names, and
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
	tRecRel // a path: Kùzu's RECURSIVE_REL
	tList
	tStruct
	tID
	tDate
	tTimestamp
	tInterval
)

var kindNames = [...]string{
	tAny: "ANY", tBool: "BOOL", tInt32: "INT32", tInt64: "INT64", tInt128: "INT128",
	tDouble: "DOUBLE", tString: "STRING", tNode: "NODE", tRel: "REL", tRecRel: "RECURSIVE_REL",
	tList: "LIST", tStruct: "STRUCT", tID: "INTERNAL_ID",
	tDate: "DATE", tTimestamp: "TIMESTAMP", tInterval: "INTERVAL",
}

func (k kind) String() string { return kindNames[k] }

func (k kind) numeric() bool { return k >= tInt32 && k <= tDouble }

func (k kind) temporal() bool { return k == tDate || k == tTimestamp || k == tInterval }

// numericJoin is the type two numeric operands are both cast to: the wider.
func numericJoin(a, b kind) kind {
	if a > b {
		return a
	}
	return b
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
// variable could bind to, as Ladybug renders it).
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
	keys []string
	vals []any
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
	case []any:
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

// paramValue normalises a caller's parameter to an executor value, and
// reports its type. Go ints of every width are INT64, as the Ladybug binding
// binds them.
func paramValue(v any) (any, error) {
	switch n := v.(type) {
	case nil, bool, string, float64, int64:
		return n, nil
	case int:
		return int64(n), nil
	case int32:
		return int64(n), nil
	case int16:
		return int64(n), nil
	case int8:
		return int64(n), nil
	case uint8:
		return int64(n), nil
	case uint16:
		return int64(n), nil
	case uint32:
		return int64(n), nil
	case float32:
		return float64(n), nil
	case []string:
		out := make([]any, len(n))
		for i, s := range n {
			out[i] = s
		}
		return out, nil
	case []any:
		out := make([]any, len(n))
		for i, e := range n {
			pv, err := paramValue(e)
			if err != nil {
				return nil, err
			}
			out[i] = pv
		}
		return out, nil
	case map[string]any:
		keys := sortedKeys(n)
		sv := &structVal{keys: keys, vals: make([]any, len(keys))}
		for i, k := range keys {
			pv, err := paramValue(n[k])
			if err != nil {
				return nil, err
			}
			sv.vals[i] = pv
		}
		return sv, nil
	}
	return nil, fmt.Errorf("unsupported parameter type %T", v)
}

// listElemKind is the element kind of a list value: the first non-NULL
// element's.
func listElemKind(l []any) kind {
	for _, e := range l {
		if e != nil {
			return kindOf(e)
		}
	}
	return tAny
}
