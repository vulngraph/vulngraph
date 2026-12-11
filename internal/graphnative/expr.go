package graphnative

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

// cexpr is a bound expression: an evaluator, its the dialect type, and the name
// The dialect gives it as an unaliased column.
type cexpr struct {
	eval func(r *runner, row []any) any
	k    kind
	elem kind // a list's element kind
	name ename
	deps []int // slots it reads
	v    *varInfo
	// elemV describes a list's node or rel elements (collect(n)), so UNWIND
	// can bind them with n's tables.
	elemV *varInfo
	// elemSet is 1 + the property set of a list's node or rel elements
	// when they all share one (nodes(r) of a variable-length rel), else 0.
	elemSet int
	// fields are a struct's keys, when known at bind time, and fieldKinds
	// their types.
	fields     []string
	fieldKinds []kind
	// konst is set for a literal, with its value.
	konst bool
	val   any
}

func constExpr(v any, k kind, name string) *cexpr {
	return &cexpr{eval: func(*runner, []any) any { return v }, k: k, name: nameOf(name), konst: true, val: v}
}

// ename is a bound expression's dialect name. A name nests its operands'
// names, so it is kept as a tree and rendered once: concatenating each
// level's string would copy every operand's name into its parent's, and a
// long expression would bind in time quadratic in its length.
type ename struct {
	lit   string
	parts []ename
}

// nameOf joins strings and names into one name.
func nameOf(parts ...any) ename {
	if len(parts) == 1 {
		if s, ok := parts[0].(string); ok {
			return ename{lit: s}
		}
	}
	n := ename{parts: make([]ename, len(parts))}
	for i, p := range parts {
		switch x := p.(type) {
		case string:
			n.parts[i] = ename{lit: x}
		case ename:
			n.parts[i] = x
		default:
			panic(fmt.Sprintf("graphnative: nameOf(%T)", p))
		}
	}
	return n
}

// nameJoin is names joined by sep.
func nameJoin(names []ename, sep string) ename {
	parts := make([]any, 0, 2*len(names))
	for i, n := range names {
		if i > 0 {
			parts = append(parts, sep)
		}
		parts = append(parts, n)
	}
	return nameOf(parts...)
}

func (n ename) String() string {
	if n.parts == nil {
		return n.lit
	}
	var b strings.Builder
	n.write(&b)
	return b.String()
}

func (n ename) write(b *strings.Builder) {
	b.WriteString(n.lit)
	for _, p := range n.parts {
		p.write(b)
	}
}

// empty reports whether the name renders as "".
func (n ename) empty() bool {
	if n.lit != "" {
		return false
	}
	for _, p := range n.parts {
		if !p.empty() {
			return false
		}
	}
	return true
}

func varExpr(v *varInfo) *cexpr {
	slot := v.slot
	return &cexpr{eval: func(_ *runner, row []any) any { return row[slot] }, k: v.k, elem: v.elem, name: nameOf(v.name), deps: []int{slot}, v: v, fields: v.fields}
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

// idName is how the dialect names a node or rel operand: by its internal id.
func idName(e *cexpr) ename {
	if (e.k == tNode || e.k == tRel) && e.v != nil {
		return nameOf(e.v.name + "._ID")
	}
	return e.name
}

func castName(e *cexpr, to kind) ename { return nameOf("CAST(", e.name, ", "+to.String()+")") }

// floatName is the dialect's rendering of a DOUBLE literal.
func floatName(f float64) string { return strconv.FormatFloat(f, 'f', 6, 64) }

func (b *binder) expr(e cypher.Expr) *cexpr {
	b.fold.tick() // a long expression's binding stops with the compile's context
	if b.projected != nil {
		if p, ok := b.projected[cypher.FormatExpr(e)]; ok {
			return p
		}
	}
	switch x := e.(type) {
	case *cypher.NullLit:
		return constExpr(nil, tAny, "")
	case *cypher.BoolLit:
		if x.Value {
			return constExpr(true, tBool, "True")
		}
		return constExpr(false, tBool, "False")
	case *cypher.IntLit:
		if x.Big != nil {
			return constExpr(x.Big, tInt128, x.Big.String())
		}
		return constExpr(x.Value, tInt64, strconv.FormatInt(x.Value, 10))
	case *cypher.FloatLit:
		return constExpr(x.Value, tDouble, floatName(x.Value))
	case *cypher.StringLit:
		return constExpr(x.Value, tString, x.Value)
	case *cypher.Parameter:
		return b.param(x)
	case *cypher.Variable:
		v, ok := b.sc.vars[x.Name]
		if !ok && b.hiddenLambdas[x.Name] {
			fail(ClassRuntime, "Runtime exception: Lambda paramName %s cannot found.", x.Name)
		}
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
		name := nameOf("IS_NULL(", o.name, ")")
		if not {
			name = nameOf("IS_NOT_NULL(", o.name, ")")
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
		if l, ok := v.(*listVal); ok {
			elem = listElemKind(l)
		}
	}
	return &cexpr{k: k, elem: elem, name: nameOf("$" + name), eval: func(r *runner, _ []any) any { return r.params[name] }}
}

func (b *binder) property(x *cypher.PropertyAccess) *cexpr {
	if x.Key == "*" {
		fail(ClassRejected, "Binder exception: Cannot bind %s.* as a single property expression.", cypher.FormatExpr(x.Subject))
	}
	s := b.expr(x.Subject)
	key := x.Key
	name := nameOf(s.name, "."+key)
	if s.k == tStruct {
		name = nameOf("STRUCT_EXTRACT(", s.name, ","+key+")")
	}
	if s.v != nil && s.v.unwound {
		name = nameOf("STRUCT_EXTRACT(", s.name, ","+key+")")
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
	if s.v != nil && s.v.projectedSet && !slices.Contains(b.sets.list[s.v.set].names, key) {
		fail(ClassRejected, "Binder exception: Invalid struct field name: %s.", key)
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
			vn := s.name.String()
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
	for i, it := range x.Items {
		items[i] = b.expr(it)
	}
	var elemV *varInfo
	var fields []string
	if len(items) > 0 {
		elemV, fields = items[0].v, items[0].fields
	}
	elem := unify(items, unifyList)
	names := make([]ename, len(items))
	for i, it := range items {
		names[i] = it.name
	}
	return &cexpr{k: tList, elem: elem, elemV: elemV, fields: fields, name: nameOf("LIST_CREATION(", nameJoin(names, ","), ")"), deps: mergeDeps(items...),
		eval: func(r *runner, row []any) any {
			r.alloc(slotsBytes(len(items)))
			out := make([]any, len(items))
			for i, it := range items {
				out[i] = it.eval(r, row)
			}
			return newList(out)
		}}
}

func (b *binder) mapLit(x *cypher.MapLit) *cexpr {
	if len(x.Entries) == 0 {
		// the dialect's grammar has no empty struct literal (measured).
		fail(ClassRejected, "Parser exception: Invalid input <{}>: an empty map literal is not supported")
	}
	keys := make([]string, len(x.Entries))
	vals := make([]*cexpr, len(x.Entries))
	names := make([]ename, len(x.Entries))
	for i, en := range x.Entries {
		keys[i] = en.Key
		vals[i] = b.expr(en.Value)
		names[i] = vals[i].name
	}
	kinds := make([]kind, len(vals))
	for i, v := range vals {
		kinds[i] = v.k
	}
	return &cexpr{k: tStruct, fields: keys, fieldKinds: kinds, name: nameOf("STRUCT_PACK(", nameJoin(names, ","), ")"), deps: mergeDeps(vals...),
		eval: func(r *runner, row []any) any {
			r.alloc(structBoxBytes + slotBytes*int64(len(vals)))
			out := make([]any, len(vals))
			for i, v := range vals {
				out[i] = v.eval(r, row)
			}
			return newStruct(keys, out)
		}}
}

func (b *binder) unary(x *cypher.Unary) *cexpr {
	o := b.expr(x.Operand)
	switch x.Op {
	case cypher.OpNot:
		requireBool(o)
		return &cexpr{k: tBool, name: nameOf("NOT(", o.name, ")"), deps: o.deps, eval: func(r *runner, row []any) any {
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
		return &cexpr{k: o.k, name: nameOf("NEGATE(", o.name, ")"), deps: o.deps, eval: func(r *runner, row []any) any {
			v := o.eval(r, row)
			if v == nil {
				return nil
			}
			switch x := v.(type) {
			case float64:
				return -x
			case float32:
				return -x
			case uint8:
				return -x // an unsigned negation wraps (measured)
			case uint16:
				return -x
			case uint32:
				return -x
			case uint64:
				return -x
			}
			return arith('-', zeroOf(v), v, kindOf(v))
		}}
	case cypher.OpPlus:
		return o
	}
	args := []*cexpr{o}
	e := bindFactorial(b, args)
	e.name, e.deps = nameOf("FACTORIAL(", args[0].name, ")"), o.deps
	return e
}

func zeroOf(v any) any { return narrow(int64(0), kindOf(v)) }

func (b *binder) index(x *cypher.Index) *cexpr {
	return b.extract(b.expr(x.Subject), b.expr(x.Index))
}

// extract is l[i], the dialect's LIST_EXTRACT: 1-based, negative from the end, on
// a list or a string's characters.
func (b *binder) extract(l, i *cexpr) *cexpr {
	if l.k != tList && l.k != tString && l.k != tAny {
		unsupported("indexing a " + l.k.String())
	}
	k := l.elem
	if l.k == tString {
		k = tString
	}
	return &cexpr{k: k, name: nameOf("LIST_EXTRACT(", l.name, ",", i.name, ")"), deps: mergeDeps(l, i), eval: func(r *runner, row []any) any {
		lv, iv := l.eval(r, row), i.eval(r, row)
		if lv == nil || iv == nil {
			return nil
		}
		n := toInt64(iv)
		if n == 0 {
			fail(ClassRuntime, "Runtime exception: List extract takes 1-based position.")
		}
		if s, ok := lv.(string); ok {
			r.work(len(s))
			count := int64(utf8.RuneCountInString(s))
			if n < 0 {
				n += count + 1
			}
			if n < 1 || n > count {
				return ""
			}
			return runeRange(s, n-1, n)
		}
		list := lv.(*listVal).items
		if n < 0 {
			n += int64(len(list)) + 1
		}
		if n < 1 || n > int64(len(list)) {
			fail(ClassRuntime, "Runtime exception: list_extract(list, index): index=%d is out of range.", toInt64(iv))
		}
		return list[n-1]
	}}
}

// slice is list[from:to]: the dialect's LIST_SLICE, 1-based with the end included
// (measured: [1,2,3][1:2] is [1,2]); an omitted bound is 1 or -1.
func (b *binder) slice(x *cypher.Slice) *cexpr {
	l := b.expr(x.Subject)
	from := &cexpr{k: tInt64, name: nameOf("CAST(1, INT64)"), konst: true, val: int64(1), eval: func(*runner, []any) any { return int64(1) }}
	to := &cexpr{k: tInt64, name: nameOf("CAST(-1, INT64)"), konst: true, val: int64(-1), eval: func(*runner, []any) any { return int64(-1) }}
	if x.From != nil {
		from = b.expr(x.From)
	}
	if x.To != nil {
		to = b.expr(x.To)
	}
	return b.sliceOf(l, from, to)
}

// sliceOf is LIST_SLICE(l, from, to) on a list or a string: positions are
// 1-based and inclusive, 0 is 1, and a negative one counts from the end
// (measured: list_slice([1,2,3,4], -2, 4) is [3,4], (2, -1) is [2,3,4]).
func (b *binder) sliceOf(l, from, to *cexpr) *cexpr {
	if l.k != tList && l.k != tString && l.k != tAny {
		unsupported("slicing a " + l.k.String())
	}
	return &cexpr{k: l.k, elem: l.elem, elemV: l.elemV, name: nameOf("LIST_SLICE(", l.name, ",", from.name, ",", to.name, ")"), deps: mergeDeps(l, from, to), eval: func(r *runner, row []any) any {
		lv, fv, tv := l.eval(r, row), from.eval(r, row), to.eval(r, row)
		if lv == nil || fv == nil || tv == nil {
			return nil
		}
		s, isString := lv.(string)
		var list *listVal
		n := 0
		if isString {
			r.work(len(s))
			n = utf8.RuneCountInString(s)
		} else {
			list = lv.(*listVal)
			n = len(list.items)
		}
		pos := func(i int64) int64 {
			if i < 0 {
				return int64(n) + i + 1
			}
			return i
		}
		start, end := max(pos(toInt64(fv)), 1), min(pos(toInt64(tv)), int64(n))
		if start > end {
			if isString {
				return ""
			}
			return emptyList()
		}
		if isString {
			return runeRange(s, start-1, end)
		}
		r.alloc(slotsBytes(int(end - start + 1)))
		return subList(append([]any{}, list.items[start-1:end]...), list.depth)
	}}
}

// runeRange is s's characters [from, to), 0-based: a substring sharing s's
// bytes, found without decoding s into a slice of runes.
func runeRange(s string, from, to int64) string {
	if from < 0 {
		from = 0
	}
	if to <= from {
		return ""
	}
	start, i := len(s), int64(0)
	for off := range s {
		switch i {
		case from:
			start = off
		case to:
			return s[start:off]
		}
		i++
	}
	return s[start:]
}
