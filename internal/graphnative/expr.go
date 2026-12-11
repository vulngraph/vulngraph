package graphnative

import (
	"slices"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

// cexpr is a bound expression: an evaluator, its Kùzu type, and the name
// Kùzu gives it as an unaliased column.
type cexpr struct {
	eval func(r *runner, row []any) any
	k    kind
	elem kind // a list's element kind
	name string
	deps []int // slots it reads
	v    *varInfo
	// elemV describes a list's node or rel elements (collect(n)), so UNWIND
	// can bind them with n's tables.
	elemV *varInfo
	// elemSet is 1 + the property set of a list's node or rel elements
	// when they all share one (nodes(r) of a variable-length rel), else 0.
	elemSet int
	// fields are a struct's keys, when known at bind time.
	fields []string
	// konst is set for a literal, with its value.
	konst bool
	val   any
}

func constExpr(v any, k kind, name string) *cexpr {
	return &cexpr{eval: func(*runner, []any) any { return v }, k: k, name: name, konst: true, val: v}
}

func varExpr(v *varInfo) *cexpr {
	slot := v.slot
	return &cexpr{eval: func(_ *runner, row []any) any { return row[slot] }, k: v.k, elem: v.elem, name: v.name, deps: []int{slot}, v: v, fields: v.fields}
}

func mergeDeps(es ...*cexpr) []int {
	var out []int
	for _, e := range es {
		if e == nil {
			continue
		}
		for _, d := range e.deps {
			if !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
	}
	return out
}

// idName is how Kùzu names a node or rel operand: by its internal id.
func idName(e *cexpr) string {
	if (e.k == tNode || e.k == tRel) && e.v != nil {
		return e.v.name + "._ID"
	}
	return e.name
}

func castName(e *cexpr, to kind) string { return "CAST(" + e.name + ", " + to.String() + ")" }

// floatName is Kùzu's rendering of a DOUBLE literal.
func floatName(f float64) string { return strconv.FormatFloat(f, 'f', 6, 64) }

func (b *binder) expr(e cypher.Expr) *cexpr {
	switch x := e.(type) {
	case *cypher.NullLit:
		return constExpr(nil, tAny, "")
	case *cypher.BoolLit:
		if x.Value {
			return constExpr(true, tBool, "True")
		}
		return constExpr(false, tBool, "False")
	case *cypher.IntLit:
		return constExpr(x.Value, tInt64, strconv.FormatInt(x.Value, 10))
	case *cypher.FloatLit:
		return constExpr(x.Value, tDouble, floatName(x.Value))
	case *cypher.StringLit:
		return constExpr(x.Value, tString, x.Value)
	case *cypher.Parameter:
		return b.param(x)
	case *cypher.Variable:
		v, ok := b.sc.vars[x.Name]
		if !ok {
			fail(ClassRejected, "Binder exception: Variable %s is not in scope.", x.Name)
		}
		return varExpr(v)
	case *cypher.PropertyAccess:
		return b.property(x)
	case *cypher.ListLit:
		return b.list(x)
	case *cypher.MapLit:
		return b.mapLit(x)
	case *cypher.Unary:
		return b.unary(x)
	case *cypher.Binary:
		return b.binary(x)
	case *cypher.IsNull:
		o := b.expr(x.Operand)
		not := x.Not
		name := "IS_NULL(" + o.name + ")"
		if not {
			name = "IS_NOT_NULL(" + o.name + ")"
		}
		return &cexpr{k: tBool, name: name, deps: o.deps, eval: func(r *runner, row []any) any {
			return (o.eval(r, row) == nil) != not
		}}
	case *cypher.Index:
		return b.index(x)
	case *cypher.Slice:
		return b.slice(x)
	case *cypher.FunctionCall:
		return b.call(x)
	case *cypher.Case:
		return b.caseExpr(x)
	case *cypher.Cast:
		return b.cast(x)
	case *cypher.ListComprehension:
		return b.comprehension(x)
	case *cypher.Quantifier:
		return b.quantifier(x)
	case *cypher.PatternExpr:
		return b.existsPattern([]*cypher.PatternPart{{Element: x.Element}}, nil, nil, cypher.SubqueryExists, cypher.FormatExpr(x))
	case *cypher.Subquery:
		return b.existsPattern(x.Pattern, x.Where, x.Hint, x.Kind, cypher.FormatExpr(x))
	case *cypher.LabelCheck:
		fail(ClassRejected, "Parser exception: a label predicate (n:Label) is not supported; use label(n) = 'Label'")
	}
	unsupported(cypher.FormatExpr(e))
	return nil
}

// unsupported refuses a construct the native engine does not implement.
func unsupported(what string) {
	fail(ClassRejected, "Binder exception: %s is not supported", what)
}

func (b *binder) param(x *cypher.Parameter) *cexpr {
	name := x.Name
	if !slices.Contains(b.plan.params, name) {
		b.plan.params = append(b.plan.params, name)
	}
	k, elem := tAny, tAny
	if v, ok := b.params[name]; ok {
		k = kindOf(v)
		if l, ok := v.([]any); ok {
			elem = listElemKind(l)
		}
	}
	return &cexpr{k: k, elem: elem, name: "$" + name, eval: func(r *runner, _ []any) any { return r.params[name] }}
}

func (b *binder) property(x *cypher.PropertyAccess) *cexpr {
	if x.Key == "*" {
		fail(ClassRejected, "Binder exception: Cannot bind %s.* as a single property expression.", cypher.FormatExpr(x.Subject))
	}
	s := b.expr(x.Subject)
	key := x.Key
	name := s.name + "." + key
	if s.v != nil && s.v.unwound {
		name = "STRUCT_EXTRACT(" + s.name + "," + key + ")"
		switch key {
		case "_ID":
			e := bindID(b, []*cexpr{s})
			e.name = name
			return e
		case "_LABEL":
			e := unary(tString, func(v any) any { return b.labelOf(v) })(b, []*cexpr{s})
			e.name, e.deps = name, s.deps
			return e
		}
	}
	switch s.k {
	case tNode, tRel:
		var tables []int
		if s.v != nil {
			tables = s.v.tables
		}
		node := s.k == tNode
		if tables == nil {
			tables = allTables(b.cat, node)
		}
		n := len(b.cat.rels)
		if node {
			n = len(b.cat.nodes)
		}
		cols := make([]int, n)
		for i := range cols {
			cols[i] = -1
		}
		k := tAny
		for _, t := range tables {
			var ix map[string]int
			var tc []Column
			if node {
				ix, tc = b.cat.nodes[t].colIx, b.cat.nodes[t].cols
			} else {
				ix, tc = b.cat.rels[t].colIx, b.cat.rels[t].cols
			}
			if c, ok := ix[key]; ok {
				cols[t] = c
				if k == tAny {
					k = colType(tc[c].Type)
				}
			}
		}
		if k == tAny {
			vn := s.name
			if s.v != nil {
				vn = s.v.name
			}
			fail(ClassRejected, "Binder exception: Cannot find property %s for %s.", key, vn)
		}
		return &cexpr{k: k, name: name, deps: s.deps, eval: func(r *runner, row []any) any {
			switch v := s.eval(r, row).(type) {
			case nodeRef:
				if c := cols[v.t]; c >= 0 {
					return nodeProp(r.snap, r.cat, v, c)
				}
			case relRef:
				if c := cols[v.t]; c >= 0 {
					return relProp(r.snap, r.cat, v, c)
				}
			}
			return nil
		}}
	case tStruct, tAny:
		return &cexpr{k: tAny, name: name, deps: s.deps, eval: func(r *runner, row []any) any {
			if sv, ok := s.eval(r, row).(*structVal); ok {
				for i, k := range sv.keys {
					if k == key {
						return sv.vals[i]
					}
				}
			}
			return nil
		}}
	}
	fail(ClassRejected, "Binder exception: %s has data type %s. NODE, REL or STRUCT was expected.", s.name, s.k)
	return nil
}

func allTables(cat *Catalog, node bool) []int {
	n := len(cat.rels)
	if node {
		n = len(cat.nodes)
	}
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

func (b *binder) list(x *cypher.ListLit) *cexpr {
	items := make([]*cexpr, len(x.Items))
	names := make([]string, len(x.Items))
	elem := tAny
	for i, it := range x.Items {
		items[i] = b.expr(it)
		names[i] = items[i].name
		k := items[i].k
		switch {
		case k == tAny:
		case elem == tAny:
			elem = k
		case elem.numeric() && k.numeric():
			elem = numericJoin(elem, k)
		}
	}
	var elemV *varInfo
	var fields []string
	if len(items) > 0 {
		elemV, fields = items[0].v, items[0].fields
	}
	return &cexpr{k: tList, elem: elem, elemV: elemV, fields: fields, name: "LIST_CREATION(" + strings.Join(names, ",") + ")", deps: mergeDeps(items...),
		eval: func(r *runner, row []any) any {
			out := make([]any, len(items))
			for i, it := range items {
				v := it.eval(r, row)
				if elem == tDouble && v != nil && kindOf(v).numeric() {
					v = toFloat(v)
				}
				out[i] = v
			}
			return out
		}}
}

func (b *binder) mapLit(x *cypher.MapLit) *cexpr {
	keys := make([]string, len(x.Entries))
	vals := make([]*cexpr, len(x.Entries))
	names := make([]string, len(x.Entries))
	for i, en := range x.Entries {
		keys[i] = en.Key
		vals[i] = b.expr(en.Value)
		names[i] = vals[i].name
	}
	return &cexpr{k: tStruct, fields: keys, name: "STRUCT_PACK(" + strings.Join(names, ",") + ")", deps: mergeDeps(vals...),
		eval: func(r *runner, row []any) any {
			sv := &structVal{keys: keys, vals: make([]any, len(vals))}
			for i, v := range vals {
				sv.vals[i] = v.eval(r, row)
			}
			return sv
		}}
}

func (b *binder) unary(x *cypher.Unary) *cexpr {
	o := b.expr(x.Operand)
	switch x.Op {
	case cypher.OpNot:
		requireBool(o)
		return &cexpr{k: tBool, name: "NOT(" + o.name + ")", deps: o.deps, eval: func(r *runner, row []any) any {
			v := o.eval(r, row)
			if v == nil {
				return nil
			}
			return !v.(bool)
		}}
	case cypher.OpNegate:
		if !o.k.numeric() && o.k != tAny {
			fail(ClassRejected, "Binder exception: Cannot match a built-in function for given function NEGATE(%s).", o.k)
		}
		return &cexpr{k: o.k, name: "NEGATE(" + o.name + ")", deps: o.deps, eval: func(r *runner, row []any) any {
			v := o.eval(r, row)
			if v == nil {
				return nil
			}
			if f, ok := v.(float64); ok {
				return -f
			}
			return arith('-', zeroOf(v), v)
		}}
	case cypher.OpPlus:
		return o
	}
	unsupported("the factorial operator")
	return nil
}

func zeroOf(v any) any {
	if _, ok := v.(int32); ok {
		return int32(0)
	}
	return int64(0)
}

func (b *binder) index(x *cypher.Index) *cexpr {
	l, i := b.expr(x.Subject), b.expr(x.Index)
	if l.k != tList && l.k != tAny {
		unsupported("indexing a " + l.k.String())
	}
	return &cexpr{k: l.elem, name: "LIST_EXTRACT(" + l.name + "," + i.name + ")", deps: mergeDeps(l, i), eval: func(r *runner, row []any) any {
		lv, iv := l.eval(r, row), i.eval(r, row)
		if lv == nil || iv == nil {
			return nil
		}
		n := toInt64(iv)
		if n == 0 {
			fail(ClassRuntime, "Runtime exception: List extract takes 1-based position.")
		}
		list := lv.([]any)
		if n < 0 {
			n += int64(len(list)) + 1
		}
		if n < 1 || n > int64(len(list)) {
			fail(ClassRuntime, "Runtime exception: list_extract(list, index): index=%d is out of range.", toInt64(iv))
		}
		return list[n-1]
	}}
}

// slice is list[from:to]: Kùzu's LIST_SLICE, 1-based with the end included
// (measured: [1,2,3][1:2] is [1,2]).
func (b *binder) slice(x *cypher.Slice) *cexpr {
	l := b.expr(x.Subject)
	if l.k != tList && l.k != tAny {
		unsupported("slicing a " + l.k.String())
	}
	from, to := constExpr(int64(1), tInt64, "1"), (*cexpr)(nil)
	if x.From != nil {
		from = b.expr(x.From)
	}
	if x.To != nil {
		to = b.expr(x.To)
	}
	name := "LIST_SLICE(" + l.name + "," + from.name + ","
	if to != nil {
		name += to.name
	}
	return &cexpr{k: tList, elem: l.elem, elemV: l.elemV, name: name + ")", deps: mergeDeps(l, from, to), eval: func(r *runner, row []any) any {
		lv, fv := l.eval(r, row), from.eval(r, row)
		if lv == nil || fv == nil {
			return nil
		}
		list := lv.([]any)
		end := int64(len(list))
		if to != nil {
			tv := to.eval(r, row)
			if tv == nil {
				return nil
			}
			end = min(toInt64(tv), end)
		}
		start := max(toInt64(fv), 1)
		if start > end {
			return []any{}
		}
		return append([]any{}, list[start-1:end]...)
	}}
}
