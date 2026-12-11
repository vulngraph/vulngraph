package graphnative

// funcs_more.go — the list, string and conversion functions measured as
// present in the graph engine (RANGE, REPEAT, TO_STRING, …), with its NULL and
// bound semantics.

import (
	"math"
	"math/big"
	"strings"
)

// nullable evaluates args and calls f unless one of them is NULL.
func nullable(k kind, args []*cexpr, f func(r *runner, vals []any) any) *cexpr {
	return &cexpr{k: k, eval: func(r *runner, row []any) any {
		vals := make([]any, len(args))
		for i, a := range args {
			if vals[i] = a.eval(r, row); vals[i] == nil {
				return nil
			}
		}
		return f(r, vals)
	}}
}

func bindRound(_ *binder, args []*cexpr) *cexpr {
	return nullable(tDouble, args, func(r *runner, v []any) any {
		p := math.Pow(10, float64(toInt64(v[1])))
		return math.Round(toFloat(v[0])*p) / p
	})
}

// maxRange bounds RANGE so one call cannot allocate without limit; the
// result budget refuses far smaller lists anyway.
const maxRange = 1 << 24

func bindRange(_ *binder, args []*cexpr) *cexpr {
	e := nullable(tList, args, func(r *runner, v []any) any {
		from, to, step := toInt64(v[0]), toInt64(v[1]), int64(1)
		if len(v) == 3 {
			step = toInt64(v[2])
		}
		if step == 0 {
			fail(ClassRuntime, "Runtime exception: Step of range cannot be 0.")
		}
		n := rangeLen(from, to, step)
		if n > maxRange {
			fail(ClassResourceLimit, bufferFullMessage)
		}
		// Each item is a slot and its boxed INT64; the list is charged
		// once built (charged).
		r.checkTransient(slotsBytes(int(n)) + wordBytes*n)
		out := make([]any, n)
		for i := range out {
			r.tick()
			out[i] = from + int64(i)*step
		}
		return flatList(out)
	})
	e.elem = tInt64
	return e
}

// rangeLen is how many values range(from, to, step) has, computed
// without overflow; past maxRange it is maxRange + 1.
func rangeLen(from, to, step int64) int64 {
	if (step > 0 && from > to) || (step < 0 && from < to) {
		return 0
	}
	span := new(big.Int).Sub(big.NewInt(to), big.NewInt(from))
	span.Quo(span, big.NewInt(step))
	if !span.IsInt64() || span.Int64() >= maxRange {
		return maxRange + 1
	}
	return span.Int64() + 1
}

// repeatBytes is the size of n copies of s bytes, refused past maxRange:
// the check divides, so a huge n cannot wrap the product.
func repeatBytes(s, n int64) int64 {
	if s > 0 && n > maxRange/s {
		fail(ClassResourceLimit, bufferFullMessage)
	}
	return s * n
}

func bindRepeat(_ *binder, args []*cexpr) *cexpr {
	stringArg("REPEAT", args, 0)
	return nullable(tString, args, func(r *runner, v []any) any {
		n := toInt64(v[1])
		s := v[0].(string)
		if n <= 0 || s == "" {
			return ""
		}
		r.checkTransient(repeatBytes(int64(len(s)), n))
		return strings.Repeat(s, int(n))
	})
}

func bindToString(_ *binder, args []*cexpr) *cexpr {
	failUntypedNull(args[0])
	e := nullable(tString, args, func(r *runner, v []any) any {
		// A value's text is about as large as the value.
		r.checkTransient(2 * r.valueBytes(v[0], r.room()))
		return r.castValue(v[0], tString)
	})
	e.name = nameOf("TO_STRING(", args[0].name, ")")
	return e
}

func bindToInt64(_ *binder, args []*cexpr) *cexpr {
	return nullable(tInt64, args, func(r *runner, v []any) any { return r.castValue(v[0], tInt64) })
}

func bindReplace(_ *binder, args []*cexpr) *cexpr {
	for i := range args {
		stringArg("REPLACE", args, i)
	}
	return nullable(tString, args, func(r *runner, v []any) any {
		s, old, rep := v[0].(string), v[1].(string), v[2].(string)
		r.work(len(s))
		if grow := int64(len(rep)) - int64(len(old)); grow > 0 {
			r.checkTransient(int64(len(s)) + int64(strings.Count(s, old))*grow)
		}
		return strings.ReplaceAll(s, old, rep)
	})
}

func bindStringSplit(_ *binder, args []*cexpr) *cexpr {
	stringArg("STRING_SPLIT", args, 0)
	stringArg("STRING_SPLIT", args, 1)
	e := nullable(tList, args, func(r *runner, v []any) any {
		s, sep := v[0].(string), v[1].(string)
		r.work(len(s))
		// The parts share s's bytes; each is a string in Split's result
		// and one boxed in a list slot.
		n := strings.Count(s, sep) + 1
		r.checkTransient(stringsBytes(n, 0) + stringBytes*int64(n))
		return stringsToList(strings.Split(s, sep))
	})
	e.elem = tString
	return e
}

func bindIfNull(_ *binder, args []*cexpr) *cexpr {
	k := unify(args, unifyList)
	return &cexpr{k: k, eval: func(r *runner, row []any) any {
		if v := args[0].eval(r, row); v != nil {
			return v
		}
		return args[1].eval(r, row)
	}}
}

func listArg(name string, a *cexpr) {
	if a.k != tList && a.k != tAny {
		fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s)", name, a.k)
	}
}

func bindListConcat(_ *binder, args []*cexpr) *cexpr {
	listArg("LIST_CONCAT", args[0])
	listArg("LIST_CONCAT", args[1])
	if distinctKinds(args[0].elem, args[1].elem) {
		fail(ClassRejected, "Binder exception: Cannot bind LIST_CONCAT with parameter type %s and %s.", typeName(args[0]), typeName(args[1]))
	}
	e := nullable(tList, args, func(r *runner, v []any) any {
		a, c := v[0].(*listVal), v[1].(*listVal)
		r.checkTransient(slotsBytes(len(a.items) + len(c.items)))
		return concatLists(a, c)
	})
	e.elem = joinKind(args[0].elem, args[1].elem)
	return e
}

func bindListDistinct(_ *binder, args []*cexpr) *cexpr {
	listArg("LIST_DISTINCT", args[0])
	e := nullable(tList, args, func(r *runner, v []any) any {
		l := v[0].(*listVal)
		seen := map[string]bool{}
		out := []any{}
		for _, x := range l.items {
			r.tick()
			if x == nil {
				continue
			}
			k := r.keyOf([]any{x})
			if !seen[k] {
				r.alloc(int64(len(k)) + entryBytes + slotBytes)
				seen[k] = true
				out = append(out, x)
			}
		}
		return subList(out, l.depth)
	})
	e.elem, e.elemV = args[0].elem, args[0].elemV
	return e
}
