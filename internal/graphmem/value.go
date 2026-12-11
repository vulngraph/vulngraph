package graphmem

import (
	"fmt"
	"math"
	"strings"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// Kind is the runtime type of a Value.
type Kind uint8

const (
	KindNull Kind = iota
	KindString
	KindInt // INT32 columns: graphschema PropInt and PropFlag
	KindFloat
)

// Value is one property value. The zero Value is NULL.
type Value struct {
	Kind Kind
	S    string
	I    int32
	F    float64
}

// Null is the NULL value.
func Null() Value { return Value{} }

// Str is a non-NULL string, including the empty string.
func Str(s string) Value { return Value{Kind: KindString, S: s} }

// Int is a non-NULL INT32 (also the 0/1 flag columns).
func Int(i int32) Value { return Value{Kind: KindInt, I: i} }

// Float is a non-NULL DOUBLE.
func Float(f float64) Value { return Value{Kind: KindFloat, F: f} }

// IsNull reports whether v is NULL.
func (v Value) IsNull() bool { return v.Kind == KindNull }

func (v Value) String() string {
	switch v.Kind {
	case KindString:
		return fmt.Sprintf("%q", v.S)
	case KindInt:
		return fmt.Sprint(v.I)
	case KindFloat:
		return fmt.Sprint(v.F)
	}
	return "NULL"
}

// kindFor is the Value kind a property type stores.
func kindFor(t graphschema.PropType) Kind {
	switch t {
	case graphschema.PropString:
		return KindString
	case graphschema.PropInt, graphschema.PropFlag:
		return KindInt
	case graphschema.PropFloat:
		return KindFloat
	}
	return KindNull
}

// checkKind fails when v cannot be stored in a column of type t. NULL fits
// every column.
func checkKind(table string, p graphschema.Prop, v Value) error {
	if v.Kind == KindNull || v.Kind == kindFor(p.Type) {
		return nil
	}
	return fmt.Errorf("graphmem: %s.%s is %s, got %s", table, p.Name, p.Type, v)
}

// copySanitizer is graphstore's csvSanitizer: the COPY files are
// pipe-delimited, so the loader replaces a pipe or a line break inside a value
// with a space before the graph engine ever sees it.
var copySanitizer = strings.NewReplacer("|", " ", "\r\n", " ", "\r", " ", "\n", " ")

// CopyValue is the value the graph engine stores for a value graphstore's COPY loader
// emits (node_rows.go appendNodeValues, repo.go edgeRowValue), so a graph
// built through it holds what a COPY-loaded in-memory graph holds:
//
//   - nil and the empty string load as NULL: COPY reads an empty CSV field as
//     NULL for every column type, STRING included.
//   - other strings load with a pipe, CR or LF replaced by a space
//     (formatCSVValue); everything else, quotes, backslashes and leading or
//     trailing spaces included, is kept byte for byte.
//   - ints and bools load as INT32 (bool as 0/1); a value outside INT32 is an
//     error, as COPY rejects it.
//   - float64 loads as DOUBLE.
//
// Values written by Cypher literals or parameters (the sentinel MERGE, the
// score and signal refresh SETs) are not COPY values: an empty string there
// stays an empty string. Use Str for those.
func CopyValue(v any) (Value, error) {
	switch n := v.(type) {
	case nil:
		return Null(), nil
	case string:
		if n == "" {
			return Null(), nil
		}
		return Str(copySanitizer.Replace(n)), nil
	case int32:
		return Int(n), nil
	case int:
		return int64Value(int64(n))
	case int64:
		return int64Value(n)
	case uint8:
		return Int(int32(n)), nil
	case bool:
		if n {
			return Int(1), nil
		}
		return Int(0), nil
	case float64:
		return Float(n), nil
	}
	return Value{}, fmt.Errorf("graphmem: CopyValue: unsupported loader value %T", v)
}

func int64Value(n int64) (Value, error) {
	if n < math.MinInt32 || n > math.MaxInt32 {
		return Value{}, fmt.Errorf("graphmem: CopyValue: %d overflows INT32", n)
	}
	return Int(int32(n)), nil
}

// CopyValues converts a loader row with CopyValue.
func CopyValues(vals []any) ([]Value, error) {
	out := make([]Value, len(vals))
	for i, v := range vals {
		cv, err := CopyValue(v)
		if err != nil {
			return nil, fmt.Errorf("column %d: %w", i, err)
		}
		out[i] = cv
	}
	return out, nil
}
