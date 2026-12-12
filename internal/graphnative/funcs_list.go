package graphnative

// funcs_list.go — the dialect's list functions, with the NULL handling, bounds and
// names measured on the graph engine.

import (
	"math/big"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

// listAliases are alternative names the graph engine binds to, and names columns
// by, one list function (measured: array_cat is LIST_CONCAT).
var listAliases = map[string]string{
	"LIST_CAT": "LIST_CONCAT", "ARRAY_CONCAT": "LIST_CONCAT", "ARRAY_CAT": "LIST_CONCAT",
	"ARRAY_APPEND": "LIST_APPEND", "ARRAY_PUSH_BACK": "LIST_APPEND",
	"ARRAY_PREPEND": "LIST_PREPEND", "ARRAY_PUSH_FRONT": "LIST_PREPEND",
	"LIST_INDEXOF": "LIST_POSITION", "ARRAY_POSITION": "LIST_POSITION", "ARRAY_INDEXOF": "LIST_POSITION",
	"LIST_HAS": "LIST_CONTAINS", "ARRAY_CONTAINS": "LIST_CONTAINS", "ARRAY_HAS": "LIST_CONTAINS",
	"LIST_ELEMENT": "LIST_EXTRACT", "ARRAY_SLICE": "LIST_SLICE", "CARDINALITY": "SIZE",
}

func addListFuncs(m map[string]scalarFunc) {
	m["LIST_CREATION"] = scalarFunc{0, -1, bindListCreation}
	m["LIST_APPEND"] = scalarFunc{2, 2, bindListAppend(true)}
	m["LIST_PREPEND"] = scalarFunc{2, 2, bindListAppend(false)}
	m["LIST_POSITION"] = scalarFunc{2, 2, bindListPosition}
	m["LIST_HAS_ALL"] = scalarFunc{2, 2, bindListHas(true)}
	m["LIST_HAS_ANY"] = scalarFunc{2, 2, bindListHas(false)}
	m["LIST_REVERSE"] = scalarFunc{1, 1, bindListReverse}
	m["LIST_SORT"] = scalarFunc{1, 3, bindListSort(false)}
	m["LIST_REVERSE_SORT"] = scalarFunc{1, 2, bindListSort(true)}
	m["LIST_UNIQUE"] = scalarFunc{1, 1, bindListUnique}
	m["LIST_TO_STRING"] = scalarFunc{2, 2, bindListToString}
	m["LIST_EXTRACT"] = scalarFunc{2, 2, bindListExtract}
	m["ARRAY_EXTRACT"] = scalarFunc{2, 2, bindArrayExtract}
	m["LIST_SLICE"] = scalarFunc{3, 3, bindListSlice}
	m["LIST_SUM"] = scalarFunc{1, 1, bindListFold("LIST_SUM")}
	m["LIST_PRODUCT"] = scalarFunc{1, 1, bindListFold("LIST_PRODUCT")}
	m["LIST_MIN"] = scalarFunc{1, 1, bindListBest(-1)}
	m["LIST_MAX"] = scalarFunc{1, 1, bindListBest(1)}
	m["LIST_ANY_VALUE"] = scalarFunc{1, 1, bindListAnyValue}
}

func bindListCreation(b *binder, args []*cexpr) *cexpr {
	elem := unify(args, unifyList)
	e := &cexpr{k: tList, elem: elem, eval: func(r *runner, row []any) any {
		r.checkTransient(slotsBytes(len(args)))
		out := make([]any, len(args))
		for i, a := range args {
			out[i] = a.eval(r, row)
		}
		return newList(out)
	}}
	if len(args) > 0 {
		e.elemV = args[0].v
	}
	return e
}

// bindListAppend is LIST_APPEND(l, x) or LIST_PREPEND(l, x); a NULL list or
// value is NULL (measured), and x must have l's element type.
func bindListAppend(appendX bool) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		name := "LIST_PREPEND"
		if appendX {
			name = "LIST_APPEND"
		}
		l, x := args[0], args[1]
		if l.k != tList && l.k != tAny {
			fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s,%s)\nExpected: (LIST,ANY) -> LIST\n", name, typeName(l), typeName(x))
		}
		if distinctKinds(l.elem, x.k) {
			fail(ClassRejected, "Binder exception: Cannot bind %s with parameter type %s and %s.", name, typeName(l), typeName(x))
		}
		e := nullable(tList, args, func(r *runner, v []any) any {
			list := v[0].(*listVal)
			r.checkTransient(slotsBytes(len(list.items) + 1))
			out := make([]any, 0, len(list.items)+1)
			if appendX {
				out = append(append(out, list.items...), v[1])
			} else {
				out = append(append(out, v[1]), list.items...)
			}
			depth := max(list.depth, depthOf(v[1])+1)
			checkDepth(depth)
			return subList(out, depth)
		})
		e.elem, e.elemV = joinKind(l.elem, x.k), l.elemV
		return e
	}
}

// bindListPosition is LIST_POSITION(l, x): x's 1-based position, 0 when
// absent.
func bindListPosition(_ *binder, args []*cexpr) *cexpr {
	listArg("LIST_POSITION", args[0])
	// Numbers are compared at their common type, as LIST_CONTAINS compares
	// them: casting x to the element type would truncate 2.5 to 2.
	if !args[1].k.numeric() || !args[0].elem.numeric() {
		args[1] = castTo(args[1], args[0].elem)
	}
	return nullable(tInt64, args, func(r *runner, v []any) any {
		for i, e := range v[0].(*listVal).items {
			r.tick()
			if e != nil && r.compareOp(cypher.OpEq, e, v[1]) == true {
				return int64(i + 1)
			}
		}
		return int64(0)
	})
}

// bindListHas is LIST_HAS_ALL(l, sub) and LIST_HAS_ANY(l, sub), over sub's
// non-NULL elements.
func bindListHas(all bool) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		listArg("LIST_HAS", args[0])
		listArg("LIST_HAS", args[1])
		return nullable(tBool, args, func(r *runner, v []any) any {
			list := v[0].(*listVal)
			for _, x := range v[1].(*listVal).items {
				r.tick()
				if x == nil {
					continue
				}
				has := r.listContains(list, x)
				if has != all {
					return has
				}
			}
			return all
		})
	}
}

func bindListReverse(_ *binder, args []*cexpr) *cexpr {
	if args[0].k != tList && args[0].k != tAny {
		fail(ClassRejected, "Binder exception: Function LIST_REVERSE did not receive correct arguments:\nActual:   (%s)\nExpected: (LIST) -> ANY\n", typeName(args[0]))
	}
	e := nullable(tList, args, func(r *runner, v []any) any {
		l := v[0].(*listVal)
		r.checkTransient(slotsBytes(len(l.items)))
		out := slices.Clone(l.items)
		slices.Reverse(out)
		return subList(out, l.depth)
	})
	e.elem, e.elemV = args[0].elem, args[0].elemV
	return e
}

// bindListSort is LIST_SORT(l [, 'ASC'|'DESC' [, 'NULLS FIRST'|'NULLS
// LAST']]) and LIST_REVERSE_SORT(l [, nulls]). NULLs sort first unless
// NULLS LAST is asked for (measured).
func bindListSort(reverse bool) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		listArg("LIST_SORT", args[0])
		for i := range args[1:] {
			stringArg("LIST_SORT", args, i+1)
		}
		e := nullable(tList, args, func(r *runner, v []any) any {
			desc, nullsLast := reverse, false
			opts := v[1:]
			if !reverse && len(opts) > 0 {
				desc = strings.EqualFold(opts[0].(string), "DESC")
				opts = opts[1:]
			}
			if len(opts) > 0 {
				nullsLast = strings.EqualFold(opts[0].(string), "NULLS LAST")
			}
			l := v[0].(*listVal)
			r.checkTransient(slotsBytes(len(l.items)))
			out := slices.Clone(l.items)
			slices.SortStableFunc(out, func(a, c any) int {
				r.tick()
				switch {
				case a == nil && c == nil:
					return 0
				case a == nil:
					return boolInt(!nullsLast)
				case c == nil:
					return -boolInt(!nullsLast)
				}
				n := r.sortCompare(a, c)
				if desc {
					n = -n
				}
				return n
			})
			return subList(out, l.depth)
		})
		e.elem, e.elemV = args[0].elem, args[0].elemV
		return e
	}
}

// boolInt is -1 for true, 1 for false: where a NULL sorts.
func boolInt(first bool) int {
	if first {
		return -1
	}
	return 1
}

// bindListUnique is LIST_UNIQUE(l): the count of distinct non-NULL elements.
func bindListUnique(_ *binder, args []*cexpr) *cexpr {
	listArg("LIST_UNIQUE", args[0])
	return nullable(tInt64, args, func(r *runner, v []any) any {
		seen := map[string]bool{}
		for _, x := range v[0].(*listVal).items {
			r.tick()
			if x != nil {
				k := r.keyOf([]any{x})
				r.alloc(int64(len(k)) + entryBytes)
				seen[k] = true
			}
		}
		return int64(len(seen))
	})
}

// bindListToString is LIST_TO_STRING(sep, l): the non-NULL elements as
// strings, joined.
func bindListToString(_ *binder, args []*cexpr) *cexpr {
	stringArg("LIST_TO_STRING", args, 0)
	listArg("LIST_TO_STRING", args[1])
	return nullable(tString, args, func(r *runner, v []any) any {
		list, sep := v[1].(*listVal), v[0].(string)
		r.checkTransient(2*r.valueBytes(list, r.room()) + int64(len(list.items))*int64(len(sep)))
		var parts []string
		for _, x := range list.items {
			r.tick()
			if x != nil {
				parts = append(parts, r.valueString(x))
			}
		}
		return strings.Join(parts, sep)
	})
}

func bindListExtract(b *binder, args []*cexpr) *cexpr {
	return b.extract(args[0], args[1])
}

// bindArrayExtract is ARRAY_EXTRACT(s, i), a character of a string; a list
// is cast to its string form first (measured: [1,2] gives "[").
func bindArrayExtract(b *binder, args []*cexpr) *cexpr {
	stringArg("ARRAY_EXTRACT", args, 0)
	e := b.extract(args[0], args[1])
	e.name = nameOf("ARRAY_EXTRACT(", args[0].name, ",", args[1].name, ")")
	return e
}

func bindListSlice(b *binder, args []*cexpr) *cexpr {
	return b.sliceOf(args[0], args[1], args[2])
}

// bindListFold is LIST_SUM and LIST_PRODUCT over the non-NULL elements:
// INT64 arithmetic that wraps (measured: list_sum([9223372036854775807, 1])
// returns a row), INT128, or DOUBLE or FLOAT arithmetic at the element type;
// an empty list is the identity.
func bindListFold(name string) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		listArg(name, args[0])
		k := args[0].elem
		if !k.numeric() && k != tAny {
			fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s)", name, typeName(args[0]))
		}
		if k == tAny || k == tInt32 {
			k = tInt64
		}
		product := name == "LIST_PRODUCT"
		return nullable(k, args, func(r *runner, v []any) any {
			var i int64
			f := 0.0
			bi := new(big.Int)
			if product {
				i, f, bi = 1, 1, big.NewInt(1)
			}
			for _, x := range v[0].(*listVal).items {
				r.tick()
				if x == nil {
					continue
				}
				switch {
				case k == tDouble || k == tFloat:
					if product {
						f *= toFloat(x)
					} else {
						f += toFloat(x)
					}
					if k == tFloat {
						f = float64(float32(f))
					}
				case k == tInt128 && product:
					bi.Mul(bi, toBig(x))
				case k == tInt128:
					bi.Add(bi, toBig(x))
				case product:
					i *= toInt64(x)
				default:
					i += toInt64(x)
				}
			}
			switch k {
			case tDouble:
				return f
			case tFloat:
				return float32(f)
			case tInt128:
				return bi
			}
			return i
		})
	}
}

// bindListBest is LIST_MIN (dir -1) and LIST_MAX (dir 1); NULL for a list
// with no non-NULL element.
func bindListBest(dir int) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		listArg("LIST_MIN", args[0])
		e := nullable(args[0].elem, args, func(r *runner, v []any) any {
			var best any
			for _, x := range v[0].(*listVal).items {
				r.tick()
				if x == nil {
					continue
				}
				if c, ok := r.compareValues(x, best); best == nil || (ok && c*dir > 0) {
					best = x
				}
			}
			return best
		})
		e.elemV = args[0].elemV
		return e
	}
}

// bindListAnyValue is LIST_ANY_VALUE(l): its first non-NULL element.
// The graph engine answers 0 for a list with none (measured); the native engine
// answers NULL.
func bindListAnyValue(_ *binder, args []*cexpr) *cexpr {
	listArg("LIST_ANY_VALUE", args[0])
	e := nullable(args[0].elem, args, func(r *runner, v []any) any {
		for _, x := range v[0].(*listVal).items {
			r.tick()
			if x != nil {
				return x
			}
		}
		return nil
	})
	if e.k == tAny {
		e.k = tInt64
	}
	return e
}
