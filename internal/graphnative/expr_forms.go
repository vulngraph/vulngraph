package graphnative

// expr_forms.go — CASE, CAST, list comprehensions and quantifiers.

import (
	"math"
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
	type arm struct{ when, then *cexpr }
	arms := make([]arm, len(x.Whens))
	all := []*cexpr{subj}
	k := tAny
	var name strings.Builder
	name.WriteString("CASE")
	for i, w := range x.Whens {
		when := b.expr(w.When)
		then := b.expr(w.Then)
		whenName := when.name
		if subj != nil {
			if !comparable(subj.k, when.k) {
				fail(ClassRejected, "Binder exception: Type Mismatch: Cannot compare types %s and %s", subj.k, when.k)
			}
			// The simple form compares with the WHEN value cast to the
			// subject's type (measured: EQUALS(a.score,CAST(50, INT32))).
			wn := when.name
			if when.k != subj.k && when.k != tAny && subj.k != tAny {
				wn = castName(when, subj.k)
			}
			whenName = "EQUALS(" + subj.name + "," + wn + ")"
		} else {
			requireBool(when)
		}
		name.WriteString(" WHEN " + whenName + " THEN " + then.name)
		arms[i] = arm{when, then}
		all = append(all, when, then)
		k = joinKind(k, then.k)
	}
	var els *cexpr
	if x.Else != nil {
		els = b.expr(x.Else)
		all = append(all, els)
		k = joinKind(k, els.k)
		name.WriteString(" ELSE " + els.name)
	} else {
		name.WriteString(" ELSE ")
	}
	return &cexpr{k: k, name: name.String(), deps: mergeDeps(all...), eval: func(r *runner, row []any) any {
		var sv any
		if subj != nil {
			sv = subj.eval(r, row)
		}
		for _, a := range arms {
			w := a.when.eval(r, row)
			if subj != nil {
				w = compareOp(cypher.OpEq, sv, w)
			}
			if w == true {
				return widen(a.then.eval(r, row), k)
			}
		}
		if els != nil {
			return widen(els.eval(r, row), k)
		}
		return nil
	}}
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
	case tInt64:
		return toInt64(v)
	case tInt128:
		return toBig(v)
	}
	return v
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
	default:
		unsupported("CAST to " + x.Type)
	}
	return &cexpr{k: k, name: "CAST(" + e.name + ", " + k.String() + ")", deps: e.deps, eval: func(r *runner, row []any) any {
		return castValue(e.eval(r, row), k)
	}}
}

func castValue(v any, k kind) any {
	if v == nil {
		return nil
	}
	if s, ok := v.(string); ok {
		if k == tString {
			return s
		}
		return castString(s, k)
	}
	switch k {
	case tString:
		return valueString(v)
	case tDouble:
		return toFloat(v)
	case tInt64:
		if f, ok := v.(float64); ok {
			return int64(math.Round(f))
		}
		if bv, ok := v.(bool); ok {
			if bv {
				return int64(1)
			}
			return int64(0)
		}
		return toInt64(v)
	case tInt32:
		n := toInt64(castValue(v, tInt64))
		if n < math.MinInt32 || n > math.MaxInt32 {
			fail(ClassRuntime, "Overflow exception: Value %d is not within INT32 range", n)
		}
		return int32(n)
	}
	return v
}

// valueString renders a scalar as Kùzu's CAST(x AS STRING) does.
func valueString(v any) string {
	switch x := v.(type) {
	case bool:
		if x {
			return "True"
		}
		return "False"
	case int32:
		return strconv.FormatInt(int64(x), 10)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return floatName(x)
	case string:
		return x
	}
	var sb strings.Builder
	valueKey(&sb, v)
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

func (b *binder) comprehension(x *cypher.ListComprehension) *cexpr {
	if x.Where != nil && x.Map != nil {
		// Ladybug's grammar has no [x IN l WHERE p | m] (measured: a parser
		// exception).
		fail(ClassRejected, "Parser exception: a list comprehension with both WHERE and | is not supported")
	}
	list := b.expr(x.List)
	where, slot := b.withLocal(x.Variable, list.elem, list.elemV, x.Where)
	var mapE *cexpr
	if x.Map != nil {
		mapE, _ = b.withLocalSlot(x.Variable, slot, list, x.Map)
	}
	if where != nil {
		requireBool(where)
	}
	k := list.elem
	if mapE != nil {
		k = mapE.k
	}
	deps := withoutSlot(mergeDeps(list, where, mapE), slot)
	return &cexpr{k: tList, elem: k, name: cypher.FormatExpr(x), deps: deps, eval: func(r *runner, row []any) any {
		lv := list.eval(r, row)
		if lv == nil {
			return nil
		}
		var out []any
		for _, e := range lv.([]any) {
			row[slot] = e
			if where != nil && where.eval(r, row) != true {
				continue
			}
			if mapE != nil {
				e = mapE.eval(r, row)
			}
			out = append(out, e)
		}
		if out == nil {
			out = []any{}
		}
		return out
	}}
}

// withLocalSlot binds e with name bound to an already allocated slot.
func (b *binder) withLocalSlot(name string, slot int, list *cexpr, e cypher.Expr) (*cexpr, int) {
	saved := b.sc
	inner := newScope()
	for _, n := range saved.order {
		inner.declare(saved.vars[n])
	}
	v := &varInfo{name: name, slot: slot, k: list.elem}
	if list.elemV != nil {
		cp := *list.elemV
		cp.name, cp.slot = name, slot
		v = &cp
	}
	inner.declare(v)
	b.sc = inner
	defer func() { b.sc = saved }()
	return b.expr(e), slot
}

func withoutSlot(deps []int, slot int) []int {
	return slices.DeleteFunc(slices.Clone(deps), func(d int) bool { return d == slot })
}

func (b *binder) quantifier(x *cypher.Quantifier) *cexpr {
	list := b.expr(x.List)
	where, slot := b.withLocal(x.Variable, list.elem, list.elemV, x.Where)
	requireBool(where)
	kindQ := x.Kind
	return &cexpr{k: tBool, name: cypher.FormatExpr(x), deps: withoutSlot(mergeDeps(list, where), slot), eval: func(r *runner, row []any) any {
		lv := list.eval(r, row)
		if lv == nil {
			return nil
		}
		n := 0
		items := lv.([]any)
		for _, e := range items {
			row[slot] = e
			if where.eval(r, row) == true {
				n++
			}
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
