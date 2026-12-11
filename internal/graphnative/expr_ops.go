package graphnative

// expr_ops.go — operators: boolean logic, comparison, arithmetic, IN and the
// string predicates, with the implicit casts and names the graph engine gives them.

import (
	"math"
	"regexp"
	"strings"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

var comparisonNames = map[cypher.BinaryOp]string{
	cypher.OpEq: "EQUALS", cypher.OpNeq: "NOT_EQUALS", cypher.OpLt: "LESS_THAN",
	cypher.OpLe: "LESS_THAN_EQUALS", cypher.OpGt: "GREATER_THAN", cypher.OpGe: "GREATER_THAN_EQUALS",
}

func (b *binder) binary(x *cypher.Binary) *cexpr {
	l, r := b.expr(x.Left), b.expr(x.Right)
	switch x.Op {
	case cypher.OpAnd, cypher.OpOr, cypher.OpXor:
		return logic(x.Op, l, r)
	case cypher.OpEq, cypher.OpNeq, cypher.OpLt, cypher.OpLe, cypher.OpGt, cypher.OpGe:
		return comparison(x.Op, l, r)
	case cypher.OpAdd, cypher.OpSub, cypher.OpMul, cypher.OpDiv, cypher.OpMod, cypher.OpPow:
		return arithmetic(x.Op, l, r)
	case cypher.OpIn:
		return inList(l, r)
	case cypher.OpStartsWith, cypher.OpEndsWith, cypher.OpContains:
		return stringPredicate(x.Op, l, r)
	case cypher.OpRegexMatch:
		return regexMatch(l, r)
	}
	name := map[cypher.BinaryOp]string{cypher.OpBitOr: "BITWISE_OR", cypher.OpBitAnd: "BITWISE_AND", cypher.OpShiftL: "BITSHIFT_LEFT", cypher.OpShiftR: "BITSHIFT_RIGHT"}[x.Op]
	args := []*cexpr{l, r}
	e := scalarFuncs[name].bind(b, args)
	e.name, e.deps = nameOf(name+"(", args[0].name, ",", args[1].name, ")"), mergeDeps(args...)
	return e
}

func logic(op cypher.BinaryOp, l, r *cexpr) *cexpr {
	requireBool(l)
	requireBool(r)
	name := map[cypher.BinaryOp]string{cypher.OpAnd: "AND", cypher.OpOr: "OR", cypher.OpXor: "XOR"}[op]
	e := &cexpr{k: tBool, name: nameOf(name+"(", l.name, ",", r.name, ")"), deps: mergeDeps(l, r)}
	defer func() {
		// The graph engine folds AND and OR over two literals, and names the column
		// by the result (measured: true AND null is "", false AND null
		// "False"); XOR it leaves alone.
		if op != cypher.OpXor && l.konst && r.konst {
			v := e.eval(nil, nil)
			*e = *constExpr(v, tBool, map[any]string{nil: "", true: "True", false: "False"}[v])
		}
	}()
	switch op {
	case cypher.OpAnd:
		e.eval = func(rn *runner, row []any) any {
			a := l.eval(rn, row)
			if a == false {
				return false
			}
			c := r.eval(rn, row)
			if c == false {
				return false
			}
			if a == nil || c == nil {
				return nil
			}
			return true
		}
	case cypher.OpOr:
		e.eval = func(rn *runner, row []any) any {
			a := l.eval(rn, row)
			if a == true {
				return true
			}
			c := r.eval(rn, row)
			if c == true {
				return true
			}
			if a == nil || c == nil {
				return nil
			}
			return false
		}
	default:
		e.eval = func(rn *runner, row []any) any {
			a, c := l.eval(rn, row), r.eval(rn, row)
			if a == nil || c == nil {
				return nil
			}
			return a.(bool) != c.(bool)
		}
	}
	return e
}

// comparable reports whether the graph engine's binder accepts comparing a and b.
func comparable(a, b kind) bool {
	switch {
	case a == tAny || b == tAny || a == b:
		return true
	case a.numeric() && b.numeric():
		return true
	case a == tString && (b.numeric() || b == tBool), b == tString && (a.numeric() || a == tBool):
		return true // STRING casts implicitly, failing at run time
	case a == tString && b.temporal(), b == tString && a.temporal():
		return true // measured: EQUALS(TO_DATE(…),CAST(2024-03-15, DATE))
	case a == tDate && b == tTimestamp, a == tTimestamp && b == tDate:
		return true
	}
	return false
}

// castNames names a numeric pair as the graph engine's comparison binding casts it:
// the narrower operand to the wider type.
func castNames(l, r *cexpr) (ename, ename) {
	ln, rn := idName(l), idName(r)
	switch {
	case l.k == tString && r.k.temporal():
		ln = castName(l, r.k)
	case r.k == tString && l.k.temporal():
		rn = castName(r, l.k)
	case l.k == tDate && r.k == tTimestamp:
		ln = castName(l, tTimestamp)
	case r.k == tDate && l.k == tTimestamp:
		rn = castName(r, tTimestamp)
	}
	if l.k.numeric() && r.k.numeric() && l.k != r.k {
		k := numericJoin(l.k, r.k)
		if l.k != k {
			ln = castName(l, k)
		}
		if r.k != k {
			rn = castName(r, k)
		}
	}
	return ln, rn
}

func comparison(op cypher.BinaryOp, l, r *cexpr) *cexpr {
	if !comparable(l.k, r.k) {
		fail(ClassRejected, "Binder exception: Type Mismatch: Cannot compare types %s and %s", l.k, r.k)
	}
	ln, rn := castNames(l, r)
	return &cexpr{k: tBool, name: nameOf(comparisonNames[op]+"(", ln, ",", rn, ")"), deps: mergeDeps(l, r),
		eval: func(rn *runner, row []any) any { return rn.compareOp(op, l.eval(rn, row), r.eval(rn, row)) }}
}

// compareOp is a comparison with three-valued logic.
func (r *runner) compareOp(op cypher.BinaryOp, a, b any) any {
	if a == nil || b == nil {
		return nil
	}
	a, b = r.coerce(a, b)
	if x, isIv := a.(intervalVal); isIv && (op == cypher.OpEq || op == cypher.OpNeq) {
		// Equality compares an interval's parts as written (measured:
		// 30 days <> 1 month); ordering normalizes them.
		y, ok := b.(intervalVal)
		return ok && x == y == (op == cypher.OpEq)
	}
	c, ok := r.compareValues(a, b)
	if !ok {
		if op != cypher.OpEq && op != cypher.OpNeq {
			return nil
		}
		eq := r.rowKey([]any{a}) == r.rowKey([]any{b})
		return eq == (op == cypher.OpEq)
	}
	switch op {
	case cypher.OpEq:
		return c == 0
	case cypher.OpNeq:
		return c != 0
	case cypher.OpLt:
		return c < 0
	case cypher.OpLe:
		return c <= 0
	case cypher.OpGt:
		return c > 0
	}
	return c >= 0
}

var arithNames = map[cypher.BinaryOp]byte{
	cypher.OpAdd: '+', cypher.OpSub: '-', cypher.OpMul: '*', cypher.OpDiv: '/', cypher.OpMod: '%', cypher.OpPow: '^',
}

func arithmetic(op cypher.BinaryOp, l, r *cexpr) *cexpr {
	sym := arithNames[op]
	deps := mergeDeps(l, r)
	if l.k.temporal() || r.k.temporal() {
		return temporalArith(op, l, r)
	}
	if op == cypher.OpAdd && (l.k == tString || r.k == tString) {
		if l.k != tString || r.k != tString {
			fail(ClassRejected, "Binder exception: Cannot match a built-in function for given function +(%s,%s).", l.k, r.k)
		}
		// the graph engine's string + treats a NULL operand as empty (measured:
		// 'x' + n.name with n.name NULL is 'x').
		return &cexpr{k: tString, name: nameOf("+(", l.name, ",", r.name, ")"), deps: deps, eval: func(rn *runner, row []any) any {
			a, c := l.eval(rn, row), r.eval(rn, row)
			switch {
			case a == nil && c == nil:
				return nil
			case a == nil:
				return c
			case c == nil:
				return a
			}
			x, y := a.(string), c.(string)
			rn.alloc(int64(len(x)) + int64(len(y)))
			return x + y
		}}
	}
	if op == cypher.OpAdd && l.k == tList && r.k == tList {
		return &cexpr{k: tList, elem: l.elem, name: nameOf("+(", l.name, ",", r.name, ")"), deps: deps, eval: func(rn *runner, row []any) any {
			a, c := l.eval(rn, row), r.eval(rn, row)
			if a == nil || c == nil {
				return nil
			}
			x, y := a.(*listVal), c.(*listVal)
			rn.alloc(slotsBytes(len(x.items) + len(y.items)))
			return concatLists(x, y)
		}}
	}
	for _, o := range []*cexpr{l, r} {
		if !o.k.numeric() && o.k != tAny {
			fail(ClassRejected, "Binder exception: Cannot match a built-in function for given function %c(%s,%s).", sym, l.k, r.k)
		}
	}
	ln, rn := l.name, r.name
	k := numericJoin(l.k, r.k)
	switch {
	case op == cypher.OpPow:
		k = tDouble
		if l.k != tDouble {
			ln = castName(l, tDouble)
		}
		if r.k != tDouble {
			rn = castName(r, tDouble)
		}
	case l.k == tAny || r.k == tAny || l.k == r.k:
	case k == tInt128 || k == tDouble || k == tFloat:
		// Each operand not of the result type is cast to it (measured:
		// +(9223372036854775808,CAST(1, INT128)), +($p,CAST(1, FLOAT))).
		if l.k != k {
			ln = castName(l, k)
		}
		if r.k != k {
			rn = castName(r, k)
		}
	case k.rank() < tInt64.rank():
		// Integers narrower than INT64 widen to their join (measured:
		// a.score + an int8 $p is +(a.score,CAST($p, INT32))).
		if l.k != k {
			ln = castName(l, k)
		}
		if r.k != k {
			rn = castName(r, k)
		}
	default:
		// Other mixed integer widths bind to SERIAL, an INT64 (measured:
		// a.score * 2 is *(CAST(a.score, SERIAL),CAST(2, SERIAL))).
		ln, rn = nameOf("CAST(", l.name, ", SERIAL)"), nameOf("CAST(", r.name, ", SERIAL)")
		k = tInt64
	}
	return &cexpr{k: k, name: nameOf(string(sym)+"(", ln, ",", rn, ")"), deps: deps, eval: func(rn *runner, row []any) any {
		a, c := l.eval(rn, row), r.eval(rn, row)
		if a == nil || c == nil {
			return nil
		}
		if sym == '^' {
			return math.Pow(toFloat(a), toFloat(c))
		}
		return arith(sym, a, c, k)
	}}
}

func inList(l, r *cexpr) *cexpr {
	if r.k != tList && r.k != tAny {
		fail(ClassRejected, "Binder exception: Cannot match a built-in function for given function LIST_CONTAINS(%s,%s).", r.k, l.k)
	}
	en, ln := l.name, r.name
	if l.k.numeric() && r.elem.numeric() && l.k != r.elem {
		// Both sides are cast to their common type (measured:
		// LIST_CONTAINS(CAST(LIST_CREATION(5,6), FLOAT[]),$p)).
		k := numericJoin(l.k, r.elem)
		if l.k != k {
			en = castName(l, k)
		}
		if r.elem != k {
			ln = nameOf("CAST(", r.name, ", "+k.String()+"[])")
		}
	}
	if distinctKinds(l.k, r.elem) {
		castTo(l, r.elem) // refuses what the graph engine refuses: 'a' IN [1, 2]
	}
	return &cexpr{k: tBool, name: nameOf("LIST_CONTAINS(", ln, ",", en, ")"), deps: mergeDeps(l, r), eval: func(rn *runner, row []any) any {
		x, list := l.eval(rn, row), r.eval(rn, row)
		if x == nil || list == nil {
			return nil
		}
		return rn.listContains(list.(*listVal), x)
	}}
}

// listContains ignores NULL elements: 2 IN [1, NULL] is false, not NULL
// (measured). It ticks once an element.
func (r *runner) listContains(list *listVal, x any) bool {
	for _, e := range list.items {
		r.tick()
		if e == nil {
			continue
		}
		if r.compareOp(cypher.OpEq, e, x) == true {
			return true
		}
	}
	return false
}

func stringPredicate(op cypher.BinaryOp, l, r *cexpr) *cexpr {
	name := map[cypher.BinaryOp]string{cypher.OpStartsWith: "STARTS_WITH", cypher.OpEndsWith: "ENDS_WITH", cypher.OpContains: "CONTAINS"}[op]
	return stringFunc(name, l, r, func(a, c string) any {
		switch op {
		case cypher.OpStartsWith:
			return strings.HasPrefix(a, c)
		case cypher.OpEndsWith:
			return strings.HasSuffix(a, c)
		}
		return strings.Contains(a, c)
	})
}

func stringFunc(name string, l, r *cexpr, f func(a, c string) any) *cexpr {
	for _, o := range []*cexpr{l, r} {
		if o.k == tNode || o.k == tRel || o.k == tRecRel || o.k == tID {
			fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s,%s)\nExpected: (STRING,STRING) -> BOOL", name, l.k, r.k)
		}
	}
	l, r = castTo(l, tString), castTo(r, tString)
	return &cexpr{k: tBool, name: nameOf(name+"(", l.name, ",", r.name, ")"), deps: mergeDeps(l, r), eval: func(rn *runner, row []any) any {
		a, c := l.eval(rn, row), r.eval(rn, row)
		if a == nil || c == nil {
			return nil
		}
		rn.work(len(a.(string)) + len(c.(string)))
		return f(a.(string), c.(string))
	}}
}

func regexMatch(l, r *cexpr) *cexpr {
	var fixed *regexp.Regexp
	if r.konst {
		if s, ok := r.val.(string); ok {
			re, err := regexp.Compile("^(?:" + s + ")$")
			if err != nil {
				fail(ClassRuntime, "Runtime exception: invalid regular expression %q", s)
			}
			fixed = re
		}
	}
	return stringFunc("REGEXP_FULL_MATCH", l, r, func(a, c string) any {
		re := fixed
		if re == nil {
			var err error
			if re, err = regexp.Compile("^(?:" + c + ")$"); err != nil {
				fail(ClassRuntime, "Runtime exception: invalid regular expression %q", c)
			}
		}
		return re.MatchString(a)
	})
}
