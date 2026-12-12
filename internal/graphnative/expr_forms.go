package graphnative

// expr_forms.go — CASE, CAST, list comprehensions and quantifiers.

import (
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

func (b *binder) caseExpr(x *cypher.Case) *cexpr {
	var subj *cexpr
	if x.Subject != nil {
		subj = b.expr(x.Subject)
	}
	whens := make([]*cexpr, len(x.Whens))
	results := make([]*cexpr, 0, len(x.Whens)+1)
	for i, w := range x.Whens {
		whens[i] = b.expr(w.When)
		if subj != nil {
			if !comparable(subj.k, whens[i].k) {
				fail(ClassRejected, "Binder exception: Type Mismatch: Cannot compare types %s and %s", subj.k, whens[i].k)
			}
		} else {
			requireBool(whens[i])
		}
		results = append(results, b.expr(w.Then))
	}
	if x.Else != nil {
		results = append(results, b.expr(x.Else))
	}
	k := unify(results, unifyCase)
	thens, els := results[:len(x.Whens)], (*cexpr)(nil)
	if x.Else != nil {
		els = results[len(results)-1]
	}
	if folded, ok := foldCase(x, subj, thens, els); ok {
		return folded
	}
	name := []any{"CASE"}
	all := []*cexpr{subj}
	for i, when := range whens {
		whenName := when.name
		if subj != nil {
			// The simple form compares with the WHEN value cast to the
			// subject's type (measured: EQUALS(a.score,CAST(50, INT32))).
			wn := when.name
			if when.k != subj.k && when.k != tAny && subj.k != tAny {
				wn = castName(when, subj.k)
			}
			whenName = nameOf("EQUALS(", subj.name, ",", wn, ")")
		}
		name = append(name, " WHEN ", whenName, " THEN ", thens[i].name)
		all = append(all, when, thens[i])
	}
	name = append(name, " ELSE ")
	if els != nil {
		all = append(all, els)
		name = append(name, els.name)
	}
	return &cexpr{k: k, name: nameOf(name...), deps: mergeDeps(all...), eval: func(r *runner, row []any) any {
		var sv any
		if subj != nil {
			sv = subj.eval(r, row)
		}
		for i, when := range whens {
			w := when.eval(r, row)
			if subj != nil {
				w = r.compareOp(cypher.OpEq, sv, w)
			}
			if w == true {
				return thens[i].eval(r, row)
			}
		}
		if els != nil {
			return els.eval(r, row)
		}
		return nil
	}}
}

// foldCase is the graph engine's folding of a searched CASE whose every WHEN is a
// boolean literal: it is the chosen result, named by it (measured: CASE
// WHEN true THEN 1 ELSE 2.5 END is the column CAST(1, DOUBLE)).
func foldCase(x *cypher.Case, subj *cexpr, thens []*cexpr, els *cexpr) (*cexpr, bool) {
	if subj != nil {
		return nil, false
	}
	for _, w := range x.Whens {
		if _, ok := w.When.(*cypher.BoolLit); !ok {
			return nil, false
		}
	}
	for i, w := range x.Whens {
		if w.When.(*cypher.BoolLit).Value {
			return thens[i], true
		}
	}
	if els != nil {
		return els, true
	}
	return constExpr(nil, tAny, ""), true
}

func joinKind(a, b kind) kind {
	switch {
	case a == tAny:
		return b
	case b == tAny:
		return a
	case a.numeric() && b.numeric():
		return numericJoin(a, b)
	}
	return a
}

// widen casts a numeric value to a wider numeric kind.
func widen(v any, k kind) any {
	if v == nil || !k.numeric() || kindOf(v) == k {
		return v
	}
	switch k {
	case tDouble:
		return toFloat(v)
	case tFloat:
		return float32(toFloat(v))
	case tInt128:
		return toBig(v)
	case tUInt64:
		return toBig(v).Uint64()
	}
	return narrow(toInt64(v), k)
}

func (b *binder) cast(x *cypher.Cast) *cexpr {
	e := b.expr(x.Expr)
	to := strings.ToUpper(x.Type)
	var k kind
	switch to {
	case "STRING":
		k = tString
	case "INT64", "INT", "INTEGER":
		k = tInt64
	case "INT32":
		k = tInt32
	case "DOUBLE":
		k = tDouble
	case "BOOL", "BOOLEAN":
		k = tBool
	case "INT128":
		k = tInt128
	case "INT8":
		k = tInt8
	case "INT16":
		k = tInt16
	case "UINT8":
		k = tUInt8
	case "UINT16":
		k = tUInt16
	case "UINT32":
		k = tUInt32
	case "UINT64":
		k = tUInt64
	case "FLOAT":
		k = tFloat
	case "DATE":
		k = tDate
	case "TIMESTAMP":
		k = tTimestamp
	case "INTERVAL":
		k = tInterval
	default:
		unsupported("CAST to " + x.Type)
	}
	return &cexpr{k: k, name: nameOf("CAST(", e.name, ", "+k.String()+")"), deps: e.deps, eval: func(r *runner, row []any) any {
		v := e.eval(r, row)
		if k == tString {
			return r.text(v)
		}
		return r.castValue(v, k)
	}}
}

// text is v cast to STRING, charged: a value's text is about as large as
// the value, which bounds it before it is built.
func (r *runner) text(v any) any {
	r.checkTransient(2 * r.valueBytes(v, r.room()))
	s := r.castValue(v, tString)
	r.chargeValue(s)
	return s
}

func (r *runner) castValue(v any, k kind) any {
	if v == nil {
		return nil
	}
	if s, ok := v.(string); ok {
		switch k {
		case tString:
			return s
		case tDate:
			return castDate(s)
		case tTimestamp:
			return castTimestamp(s)
		case tInterval:
			return parseInterval(s)
		}
		return castString(s, k)
	}
	switch k {
	case tTimestamp:
		switch x := v.(type) {
		case dateVal:
			return x.ts()
		case tsVal:
			return x
		}
		fail(ClassRuntime, "Conversion exception: Unsupported casting function from %s to TIMESTAMP.", kindOf(v))
	case tDate:
		switch x := v.(type) {
		case dateVal:
			return x
		case tsVal:
			return dateOf(x.time())
		}
		fail(ClassRuntime, "Conversion exception: Unsupported casting function from %s to DATE.", kindOf(v))
	case tInterval:
		if x, ok := v.(intervalVal); ok {
			return x
		}
		fail(ClassRuntime, "Conversion exception: Unsupported casting function from %s to INTERVAL.", kindOf(v))
	case tString:
		return r.valueString(v)
	case tDouble, tFloat:
		if _, ok := v.(bool); ok {
			fail(ClassRuntime, "Conversion exception: Cast failed. %s is not in %s range.", r.valueString(v), k)
		}
		return widen(v, k)
	case tBool:
		if b, ok := v.(bool); ok {
			return b
		}
		fail(ClassRuntime, "Conversion exception: Unsupported casting function from %s to BOOL.", kindOf(v))
	case tInt8, tInt16, tInt32, tInt64, tInt128, tUInt8, tUInt16, tUInt32, tUInt64:
		return castInt(v, k)
	}
	return v
}

// int128Min and int128Max bound INT128.
var (
	int128Max = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 127), big.NewInt(1))
	int128Min = new(big.Int).Neg(new(big.Int).Lsh(big.NewInt(1), 127))
)

// castInt is a number cast to the integer kind k; a BOOL is refused (measured:
// "Unsupported casting function from BOOL to INT8."). A DOUBLE or FLOAT rounds
// half to even (measured: to_int64(2.5) is 2), but a value below k's minimum
// overflows before rounding (measured: CAST(-0.5 AS UINT64) overflows). The
// value is range-checked against k itself, never through INT64, so CAST(1e19
// AS UINT64) fits and an overflow names k. Where the engine wraps a value
// that rounds past k's maximum (CAST(127.5 AS INT8) is -128), this overflows
// instead: a wrapped number is not a measurement.
func castInt(v any, k kind) any {
	var z *big.Int
	shown := ""
	switch x := v.(type) {
	case bool:
		fail(ClassRuntime, "Conversion exception: Unsupported casting function from BOOL to %s.", k)
	case float64, float32:
		f := toFloat(x)
		shown = strconv.FormatFloat(f, 'g', -1, 64)
		rounded := math.RoundToEven(f)
		if math.IsNaN(rounded) || math.IsInf(rounded, 0) {
			fail(ClassRuntime, "Overflow exception: Value %s is not within %s range", shown, k)
		}
		// f is below k's integer minimum exactly when floor(f) is.
		floor, _ := big.NewFloat(math.Floor(f)).Int(nil)
		if !intFits(floor, k) && floor.Sign() < 0 {
			fail(ClassRuntime, "Overflow exception: Value %s is not within %s range", shown, k)
		}
		z, _ = big.NewFloat(rounded).Int(nil)
	default:
		z = toBig(v)
		if z == nil {
			fail(ClassRuntime, "Conversion exception: Unsupported casting function from %s to %s.", kindOf(v), k)
		}
		shown = z.String()
	}
	if !intFits(z, k) {
		fail(ClassRuntime, "Overflow exception: Value %s is not within %s range", shown, k)
	}
	switch k {
	case tInt128:
		return z
	case tUInt64:
		return z.Uint64()
	}
	return narrow(z.Int64(), k)
}

// intFits reports whether z is within the integer kind k.
func intFits(z *big.Int, k kind) bool {
	switch k {
	case tInt128:
		return z.Cmp(int128Min) >= 0 && z.Cmp(int128Max) <= 0
	case tUInt64:
		return z.Sign() >= 0 && z.IsUint64()
	}
	return z.IsInt64() && fits(z.Int64(), k)
}

// valueString renders a value as the dialect's CAST(x AS STRING) does (measured:
// [1,2], [a,] with a NULL element, {a: x, b: [1,2]}, 1.500000, True).
func (r *runner) valueString(v any) string { return r.stringAt(v, 1) }

// stringAt is valueString of a value depth levels into the one rendered;
// it ticks once a list or struct item.
func (r *runner) stringAt(v any, depth int) string {
	switch x := v.(type) {
	case nil:
		return ""
	case bool:
		if x {
			return "True"
		}
		return "False"
	case int32:
		return strconv.FormatInt(int64(x), 10)
	case int64:
		return strconv.FormatInt(x, 10)
	case int8, int16, uint8, uint16, uint32:
		return strconv.FormatInt(toInt64(x), 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case float64:
		return floatName(x)
	case float32:
		return floatName(float64(x))
	case string:
		return x
	case dateVal:
		return dateString(x)
	case tsVal:
		return tsString(x)
	case intervalVal:
		return intervalString(x)
	case *listVal:
		checkDepth(depth)
		parts := make([]string, len(x.items))
		for i, e := range x.items {
			r.tick()
			parts[i] = r.stringAt(e, depth+1)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case *structVal:
		checkDepth(depth)
		parts := make([]string, len(x.keys))
		for i, k := range x.keys {
			r.tick()
			parts[i] = k + ": " + r.stringAt(x.vals[i], depth+1)
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	if s, ok := v.(interface{ String() string }); ok {
		return s.String()
	}
	var sb strings.Builder
	r.valueKey(&sb, v)
	return sb.String()
}

// withLocal binds e with an extra local variable in scope.
func (b *binder) withLocal(name string, k kind, elemV *varInfo, e cypher.Expr) (*cexpr, int) {
	saved := b.sc
	inner := newScope()
	for _, n := range saved.order {
		inner.declare(saved.vars[n])
	}
	v := &varInfo{name: name, slot: b.newSlot(), k: k}
	if elemV != nil {
		cp := *elemV
		cp.name, cp.slot = name, v.slot
		v = &cp
	}
	inner.declare(v)
	b.sc = inner
	defer func() { b.sc = saved }()
	if e == nil {
		return nil, v.slot
	}
	return b.expr(e), v.slot
}

// comprehension refuses [x IN l WHERE p | m] as the graph engine does: its grammar
// has no list comprehension, so a WHERE is a parser exception, and
// [x IN l | m] is a one-element list of the bitwise OR (x IN l) | m, which
// never binds: x IN l is BOOL (measured).
func (b *binder) comprehension(x *cypher.ListComprehension) *cexpr {
	if x.Where != nil {
		fail(ClassRejected, "Parser exception: Invalid input <%s WHERE>: a list comprehension is not supported; use list_filter(list, x -> predicate)", x.Variable)
	}
	b.expr(&cypher.Binary{Op: cypher.OpIn, Left: &cypher.Variable{Name: x.Variable, Pos: x.Pos}, Right: x.List, Pos: x.Pos})
	m := b.expr(x.Map)
	fail(ClassRejected, "Binder exception: Function BITWISE_OR did not receive correct arguments:\nActual:   (BOOL,%s)\nExpected: (INT64,INT64) -> INT64", m.k)
	return nil
}

func withoutSlot(deps []int, slot int) []int {
	return slices.DeleteFunc(slices.Clone(deps), func(d int) bool { return d == slot })
}

func (b *binder) quantifier(x *cypher.Quantifier) *cexpr {
	list := b.expr(x.List)
	where, slot := b.withLocal(x.Variable, list.elem, list.elemV, x.Where)
	requireBool(where)
	kindQ := x.Kind
	// The dialect rewrites a quantifier to a lambda function, and names it so
	// (measured: ALL(LIST_CREATION(1,2),x->x > 0), None(…), Single(…)).
	fn := [...]string{cypher.QuantAll: "ALL", cypher.QuantAny: "ANY", cypher.QuantNone: "None", cypher.QuantSingle: "Single"}[kindQ]
	name := nameOf(fn+"(", list.name, ","+x.Variable+"->"+x.WhereText+")")
	return &cexpr{k: tBool, name: name, deps: withoutSlot(mergeDeps(list, where), slot), eval: func(r *runner, row []any) any {
		lv := list.eval(r, row)
		if lv == nil {
			return nil
		}
		n := 0
		items := lv.(*listVal).items
		for _, e := range items {
			r.tick()
			row[slot] = e
			m := r.mark()
			if where.eval(r, row) == true {
				n++
			}
			r.releaseTo(m)
		}
		switch kindQ {
		case cypher.QuantAll:
			return n == len(items)
		case cypher.QuantAny:
			return n > 0
		case cypher.QuantNone:
			return n == 0
		}
		return n == 1
	}}
}
