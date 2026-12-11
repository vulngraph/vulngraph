package graphnative

// funcs_more.go — the list, string and conversion functions measured as
// present in Ladybug (RANGE, REPEAT, TO_STRING, …), with its NULL and
// bound semantics.

import (
	"math"
	"slices"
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
		var out []any
		for i := from; (step > 0 && i <= to) || (step < 0 && i >= to); i += step {
			if len(out) == maxRange {
				fail(ClassRuntime, bufferFullMessage)
			}
			if len(out)%tickEvery == 0 {
				r.checkTransient(slotBytes * (len(out) + tickEvery))
			}
			r.tick()
			out = append(out, i)
		}
		if out == nil {
			out = []any{}
		}
		return out
	})
	e.elem = tInt64
	return e
}

func bindRepeat(_ *binder, args []*cexpr) *cexpr {
	stringArg("REPEAT", args[0])
	return nullable(tString, args, func(r *runner, v []any) any {
		n := toInt64(v[1])
		s := v[0].(string)
		if n <= 0 {
			return ""
		}
		if int64(len(s))*n > maxRange {
			fail(ClassRuntime, bufferFullMessage)
		}
		r.checkTransient(len(s) * int(n))
		return strings.Repeat(s, int(n))
	})
}

func bindToString(_ *binder, args []*cexpr) *cexpr {
	e := nullable(tString, args, func(r *runner, v []any) any { return castValue(v[0], tString) })
	e.name = "TO_STRING(" + args[0].name + ")"
	return e
}

func bindToInt64(_ *binder, args []*cexpr) *cexpr {
	return nullable(tInt64, args, func(r *runner, v []any) any { return castValue(v[0], tInt64) })
}

func bindReplace(_ *binder, args []*cexpr) *cexpr {
	for _, a := range args {
		stringArg("REPLACE", a)
	}
	return nullable(tString, args, func(r *runner, v []any) any {
		return strings.ReplaceAll(v[0].(string), v[1].(string), v[2].(string))
	})
}

func bindStringSplit(_ *binder, args []*cexpr) *cexpr {
	stringArg("STRING_SPLIT", args[0])
	stringArg("STRING_SPLIT", args[1])
	e := nullable(tList, args, func(r *runner, v []any) any {
		parts := strings.Split(v[0].(string), v[1].(string))
		out := make([]any, len(parts))
		for i, p := range parts {
			out[i] = p
		}
		return out
	})
	e.elem = tString
	return e
}

func bindIfNull(_ *binder, args []*cexpr) *cexpr {
	k := joinKind(args[0].k, args[1].k)
	return &cexpr{k: k, eval: func(r *runner, row []any) any {
		if v := args[0].eval(r, row); v != nil {
			return widen(v, k)
		}
		return widen(args[1].eval(r, row), k)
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
	e := nullable(tList, args, func(r *runner, v []any) any {
		return append(slices.Clone(v[0].([]any)), v[1].([]any)...)
	})
	e.elem = joinKind(args[0].elem, args[1].elem)
	return e
}

func bindListSort(_ *binder, args []*cexpr) *cexpr {
	listArg("LIST_SORT", args[0])
	e := nullable(tList, args, func(r *runner, v []any) any {
		out := slices.Clone(v[0].([]any))
		slices.SortStableFunc(out, sortCompare)
		return out
	})
	e.elem, e.elemV = args[0].elem, args[0].elemV
	return e
}

func bindListDistinct(_ *binder, args []*cexpr) *cexpr {
	listArg("LIST_DISTINCT", args[0])
	e := nullable(tList, args, func(r *runner, v []any) any {
		seen := map[string]bool{}
		out := []any{}
		for _, x := range v[0].([]any) {
			r.tick()
			if x == nil {
				continue
			}
			k := rowKey([]any{x})
			if !seen[k] {
				seen[k] = true
				out = append(out, x)
			}
		}
		return out
	})
	e.elem, e.elemV = args[0].elem, args[0].elemV
	return e
}
