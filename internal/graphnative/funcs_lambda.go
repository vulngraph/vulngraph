package graphnative

// funcs_lambda.go — the dialect's lambda list functions: list_transform,
// list_filter and list_reduce, with x -> body and (x, y) -> body.

import (
	"strings"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

// isLambdaFunc reports whether a function's second argument is a lambda.
func isLambdaFunc(name string) bool {
	return name == "LIST_TRANSFORM" || name == "LIST_FILTER" || name == "LIST_REDUCE"
}

// lambda is a bound lambda: its body and the slots of its parameters.
type lambda struct {
	body  *cexpr
	slots []int
}

// bindLambda binds l over a list with the given elements. Its body sees the
// outer scope (measured: x -> x + n.score), but not an enclosing lambda's
// parameters, which the graph engine cannot find at run time (measured: "Lambda
// paramName x cannot found.").
func (b *binder) bindLambda(l *cypher.Lambda, list *cexpr) *lambda {
	saved := b.sc
	inner := newScope()
	for _, n := range saved.order {
		if v := saved.vars[n]; !v.lambdaParam {
			inner.declare(v)
		}
	}
	out := &lambda{}
	for i, p := range l.Params {
		v := &varInfo{name: p, slot: b.newSlot(), k: list.elem, lambdaParam: true}
		if i == 0 && list.elemV != nil {
			cp := *list.elemV
			cp.name, cp.slot, cp.lambdaParam = p, v.slot, true
			v = &cp
		}
		if i == 0 && list.elemSet > 0 {
			v.set, v.projectedSet = list.elemSet-1, true
		}
		inner.declare(v)
		out.slots = append(out.slots, v.slot)
	}
	hidden := b.hiddenLambdas
	b.hiddenLambdas = map[string]bool{}
	for n, v := range saved.vars {
		if v.lambdaParam {
			b.hiddenLambdas[n] = true
		}
	}
	b.sc = inner
	defer func() { b.sc, b.hiddenLambdas = saved, hidden }()
	out.body = b.expr(l.Body)
	return out
}

func bindLambdaList(b *binder, name string, fc *cypher.FunctionCall) *cexpr {
	var list *cexpr
	if len(fc.Args) > 0 {
		list = b.expr(fc.Args[0])
	}
	var l *cypher.Lambda
	if len(fc.Args) == 2 {
		l, _ = fc.Args[1].(*cypher.Lambda)
	}
	if list == nil || l == nil || (list.k != tList && list.k != tAny) {
		actual := make([]string, len(fc.Args))
		for i, a := range fc.Args {
			actual[i] = "ANY"
			if i == 0 {
				actual[i] = typeName(list)
			} else if _, isLambda := a.(*cypher.Lambda); !isLambda {
				actual[i] = typeName(b.expr(a))
			}
		}
		ret := "LIST"
		if name == "LIST_REDUCE" {
			ret = "ANY"
		}
		fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s)\nExpected: (LIST,ANY) -> %s\n", name, strings.Join(actual, ","), ret)
	}
	if list.k == tAny {
		fail(ClassRejected, "Binder exception: %s has data type ANY but LIST was expected.", list.name)
	}
	fn := b.bindLambda(l, list)
	e := &cexpr{name: nameOf(name+"(", list.name, ","+l.Text+")"), deps: withoutSlots(mergeDeps(list, fn.body), fn.slots)}
	switch name {
	case "LIST_TRANSFORM":
		e.k, e.elem, e.elemV = tList, fn.body.k, fn.body.v
		e.eval = func(r *runner, row []any) any {
			l, ok := list.eval(r, row).(*listVal)
			if !ok {
				return nil
			}
			r.checkTransient(slotsBytes(len(l.items)))
			out := make([]any, len(l.items))
			for i, it := range l.items {
				r.tick()
				fn.bind(row, it)
				out[i] = fn.body.eval(r, row)
			}
			return newList(out)
		}
	case "LIST_FILTER":
		if fn.body.k != tBool && fn.body.k != tAny {
			fail(ClassRejected, "Binder exception: LIST_FILTER requires the result type of lambda expression be BOOL.")
		}
		e.k, e.elem, e.elemV = tList, list.elem, list.elemV
		e.eval = func(r *runner, row []any) any {
			l, ok := list.eval(r, row).(*listVal)
			if !ok {
				return nil
			}
			// The kept items are at most the list's.
			r.checkTransient(slotsBytes(len(l.items)))
			out := []any{}
			for _, it := range l.items {
				r.tick()
				fn.bind(row, it)
				// The body's answer holds nothing it built.
				m := r.mark()
				keep := fn.body.eval(r, row) == true
				r.releaseTo(m)
				if keep {
					out = append(out, it)
				}
			}
			return subList(out, l.depth)
		}
	default: // LIST_REDUCE
		e.k = fn.body.k
		e.eval = func(r *runner, row []any) any {
			l, ok := list.eval(r, row).(*listVal)
			if !ok {
				return nil
			}
			items := l.items
			if len(items) == 0 {
				fail(ClassRuntime, "Runtime exception: Cannot execute list_reduce on an empty list.")
			}
			acc := items[0]
			for _, it := range items[1:] {
				r.tick()
				fn.bind(row, acc, it)
				acc = fn.body.eval(r, row)
			}
			return acc
		}
	}
	return e
}

// bind writes a call's arguments to the lambda's parameter slots; a
// parameter past them is NULL.
func (l *lambda) bind(row []any, vals ...any) {
	for i, s := range l.slots {
		row[s] = nil
		if i < len(vals) {
			row[s] = vals[i]
		}
	}
}

func withoutSlots(deps, slots []int) []int {
	for _, s := range slots {
		deps = withoutSlot(deps, s)
	}
	return deps
}

// typeName is the dialect's name for an expression's type, as its binder messages
// print it: a list by its element type (INT64[]).
func typeName(e *cexpr) string {
	if e == nil {
		return "ANY"
	}
	if e.k == tList && e.elem != tAny {
		return e.elem.String() + "[]"
	}
	if e.k == tStruct && e.fieldKinds != nil {
		parts := make([]string, len(e.fields))
		for i, f := range e.fields {
			parts[i] = f + " " + e.fieldKinds[i].String()
		}
		return "STRUCT(" + strings.Join(parts, ", ") + ")"
	}
	return e.k.String()
}
