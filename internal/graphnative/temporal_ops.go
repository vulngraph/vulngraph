package graphnative

// temporal_ops.go — arithmetic on DATE, TIMESTAMP and INTERVAL: the
// overloads the graph engine lists for + and - (measured), and nothing else.

import "github.com/vulngraph/vulngraph/internal/cypher"

func temporalArith(op cypher.BinaryOp, l, r *cexpr) *cexpr {
	sym := arithNames[op]
	refuse := func() {
		fail(ClassRejected, "Binder exception: Cannot match a built-in function for given function %c(%s,%s).", sym, typeName(l), typeName(r))
	}
	if op != cypher.OpAdd && op != cypher.OpSub {
		fail(ClassRejected, "Binder exception: Function %c did not receive correct arguments:\nActual:   (%s,%s)", sym, typeName(l), typeName(r))
	}
	isInt := func(k kind) bool { return k == tInt64 || k == tInt32 }
	sign := 1
	if op == cypher.OpSub {
		sign = -1
	}
	var k kind
	var f func(a, b any) any
	switch lk, rk := l.k, r.k; {
	case lk == tAny || rk == tAny:
		// A NULL operand is NULL, typed by the other (measured: +(TO_DATE(…),)).
		k = max(lk, rk)
		f = func(any, any) any { return nil }
	case lk == tInterval && rk == tInterval:
		k = tInterval
		f = func(a, b any) any {
			x, y := a.(intervalVal), b.(intervalVal)
			s := int32(sign)
			return intervalVal{months: x.months + s*y.months, days: x.days + s*y.days, micros: x.micros + int64(sign)*y.micros}
		}
	case lk == tDate && isInt(rk):
		r = castTo(r, tInt64)
		k = tDate
		f = func(a, b any) any { return a.(dateVal) + dateVal(int64(sign)*toInt64(b)) }
	case isInt(lk) && rk == tDate && sign == 1:
		l = castTo(l, tInt64)
		k = tDate
		f = func(a, b any) any { return b.(dateVal) + dateVal(toInt64(a)) }
	case lk == tDate && rk == tInterval:
		k = tDate
		f = func(a, b any) any { return shiftDate(a.(dateVal), b.(intervalVal), sign) }
	case lk == tInterval && rk == tDate && sign == 1:
		k = tDate
		f = func(a, b any) any { return shiftDate(b.(dateVal), a.(intervalVal), 1) }
	case lk == tTimestamp && rk == tInterval:
		k = tTimestamp
		f = func(a, b any) any { return shiftTS(a.(tsVal), b.(intervalVal), sign) }
	case lk == tInterval && rk == tTimestamp && sign == 1:
		k = tTimestamp
		f = func(a, b any) any { return shiftTS(b.(tsVal), a.(intervalVal), 1) }
	case lk == tDate && rk == tDate && sign == -1:
		k = tInt64
		f = func(a, b any) any { return int64(a.(dateVal) - b.(dateVal)) }
	case (lk == tTimestamp || lk == tDate) && (rk == tTimestamp || rk == tDate) && sign == -1:
		// measured: -(CAST(TO_DATE(…), TIMESTAMP),TIMESTAMP(…))
		l, r = castTo(l, tTimestamp), castTo(r, tTimestamp)
		k = tInterval
		f = func(a, b any) any { return intervalVal{micros: int64(a.(tsVal) - b.(tsVal))} }
	default:
		refuse()
	}
	return &cexpr{k: k, name: nameOf(string(sym)+"(", l.name, ",", r.name, ")"), deps: mergeDeps(l, r), eval: func(rn *runner, row []any) any {
		a, b := l.eval(rn, row), r.eval(rn, row)
		if a == nil || b == nil {
			return nil
		}
		return f(a, b)
	}}
}
