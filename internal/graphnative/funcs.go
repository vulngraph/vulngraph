package graphnative

import (
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

// aggregateNames are the aggregate functions, by the dialect's upper-case name.
var aggregateNames = map[string]bool{"COUNT": true, "COLLECT": true, "SUM": true, "AVG": true, "MIN": true, "MAX": true,
	"PERCENTILECONT": true, "PERCENTILEDISC": true}

func isAggregate(name string) bool { return aggregateNames[strings.ToUpper(name)] }

// aggSpec is one aggregate call in a projection; its result is written to
// slot before the projection's items are evaluated.
type aggSpec struct {
	fn       string
	distinct bool
	star     bool
	arg      *cexpr
	slot     int
	frac     float64 // PERCENTILECONT / PERCENTILEDISC's percentile
}

// aggCollector gathers an aggregating projection's aggregate calls.
type aggCollector struct {
	b    *binder
	aggs []*aggSpec
}

func (b *binder) call(fc *cypher.FunctionCall) *cexpr {
	name := strings.ToUpper(fc.Name)
	if aggregateNames[name] {
		return b.aggregate(name, fc)
	}
	if fc.Distinct {
		fail(ClassRejected, "Binder exception: DISTINCT is only supported for aggregate functions.")
	}
	if canon, ok := functionAliases[name]; ok {
		name = canon
	}
	if canon, ok := listAliases[name]; ok {
		name = canon
	}
	if canon, ok := libAliases[name]; ok {
		name = canon
	}
	if canon, ok := timeAliases[name]; ok {
		name = canon
	}
	if name == "CAST" && len(fc.Args) == 2 {
		if t, ok := fc.Args[1].(*cypher.StringLit); ok {
			return b.cast(&cypher.Cast{Expr: fc.Args[0], Type: t.Value, Pos: fc.Pos})
		}
	}
	if isLambdaFunc(name) {
		return charged(bindLambdaList(b, name, fc))
	}
	args := make([]*cexpr, len(fc.Args))
	for i, a := range fc.Args {
		switch a.(type) {
		case *cypher.Lambda, *cypher.NamedArg:
			fail(ClassRejected, "Binder exception: %s is not a lambda function; a lambda or named argument is not accepted.", name)
		}
		args[i] = b.expr(a)
	}
	f, ok := scalarFuncs[name]
	if !ok && unsupportedFuncs[name] {
		fail(ClassRejected, "Catalog exception: function %s is a dialect function the native graph engine does not support (ADR 101).", name)
	}
	if !ok {
		fail(ClassRejected, "Catalog exception: function %s does not exist.", name)
	}
	if len(args) < f.min || (f.max >= 0 && len(args) > f.max) {
		fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments.", name)
	}
	e := charged(f.bind(b, args))
	if e.name.empty() && !e.konst {
		names := make([]ename, len(args))
		for i, a := range args {
			names[i] = a.name
		}
		e.name = nameOf(name+"(", nameJoin(names, ","), ")")
	}
	e.deps = mergeDeps(args...)
	return e
}

// charged is e with every value it produces charged to the run's pool:
// a function's result is a new value, checked against the pool once it is
// built. A function that can build more than its arguments' size (repeat,
// lpad, range, …) also checks the size before it builds.
func charged(e *cexpr) *cexpr {
	if e.konst {
		return e
	}
	cp := *e
	cp.eval = func(r *runner, row []any) any {
		v := e.eval(r, row)
		r.chargeValue(v)
		return v
	}
	return &cp
}

func (b *binder) aggregate(name string, fc *cypher.FunctionCall) *cexpr {
	if b.agg == nil {
		fail(ClassRejected, "Binder exception: Aggregate function %s is not allowed here.", name)
	}
	collector := b.agg
	b.agg = nil
	defer func() { b.agg = collector }()
	spec := &aggSpec{fn: name, distinct: fc.Distinct, star: fc.Star, slot: b.newSlot()}
	var argName ename
	k := tInt64
	var elemV *varInfo
	elem := tAny
	if fc.Star {
		if name != "COUNT" {
			fail(ClassRejected, "Binder exception: * is only supported for COUNT.")
		}
		argName = nameOf("COUNT_STAR()")
	} else {
		percentile := name == "PERCENTILECONT" || name == "PERCENTILEDISC"
		if arity := len(fc.Args); arity != 1 && (!percentile || arity != 2) {
			fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments.", name)
		}
		spec.arg = b.expr(fc.Args[0])
		an := spec.arg.name
		if percentile {
			spec.frac, an = b.percentile(name, spec.arg, fc.Args)
		}
		if name == "COUNT" {
			an = idName(spec.arg)
		}
		if fc.Distinct {
			an = nameOf("DISTINCT ", an)
		}
		argName = nameOf(name+"(", an, ")")
		switch name {
		case "COLLECT":
			k, elem, elemV = tList, spec.arg.k, spec.arg.v
		case "SUM":
			k = sumKind(spec.arg.k)
		case "AVG":
			k = tDouble
		case "MIN", "MAX", "PERCENTILEDISC":
			k = spec.arg.k
		case "PERCENTILECONT":
			k = tDouble
		}
		if (name == "SUM" || name == "AVG") && !spec.arg.k.numeric() && spec.arg.k != tAny {
			fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s)", name, spec.arg.k)
		}
	}
	collector.aggs = append(collector.aggs, spec)
	slot := spec.slot
	return &cexpr{k: k, elem: elem, elemV: elemV, name: argName, deps: []int{slot}, eval: func(_ *runner, row []any) any { return row[slot] }}
}

// sumKind is SUM's result: the dialect sums every integer type into INT128, which
// the binding returns as *big.Int (measured), and doubles into DOUBLE.
func sumKind(k kind) kind {
	switch k {
	case tDouble, tFloat:
		return tDouble
	}
	return tInt128
}

// functionAliases are alternative spellings the graph engine binds to, and names
// columns by, one canonical function (measured: lcase('A') is LOWER(A)).
var functionAliases = map[string]string{
	"LCASE": "LOWER", "TOLOWER": "LOWER", "UCASE": "UPPER", "TOUPPER": "UPPER",
	"STRING": "TO_STRING", "SUBSTRING": "SUBSTR",
}

// unsupportedFuncs are the dialect functions the graph engine has that the native engine
// refuses, each over a type the projection does not hold (MAP, ARRAY,
// UUID, BLOB, UNION, sequences) or with an algorithm no query here relies on
// (HASH's murmur variant, SETSEED). ADR 101 lists them.
var unsupportedFuncs = map[string]bool{
	"HASH": true, "UUID": true, "TO_UUID": true, "GEN_RANDOM_UUID": true,
	"MAP": true, "MAP_KEYS": true, "MAP_VALUES": true, "MAP_EXTRACT": true, "ELEMENT_AT": true,
	"ARRAY_VALUE": true, "ARRAY_CROSS_PRODUCT": true, "ARRAY_COSINE_SIMILARITY": true, "ARRAY_DISTANCE": true,
	"ARRAY_DOT_PRODUCT": true, "ARRAY_INNER_PRODUCT": true, "ARRAY_SQUARED_DISTANCE": true,
	"BLOB": true, "TO_BLOB": true, "ENCODE": true, "DECODE": true, "OCTET_LENGTH": true,
	"UNION_VALUE": true, "UNION_TAG": true, "UNION_EXTRACT": true, "NEXTVAL": true, "CURRVAL": true,
	"SETSEED": true, "TIME_BUCKET": true, "HISTOGRAM": true, "OFFSET": true, "COST": true, "ROWID": true,
}

// scalarFunc is a non-aggregate function.
type scalarFunc struct {
	min, max int // argument count; max -1 is unbounded
	bind     func(b *binder, args []*cexpr) *cexpr
}

// unary builds a one-argument function that maps NULL to NULL.
func unary(k kind, f func(v any) any) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		a := args[0]
		return &cexpr{k: k, eval: func(r *runner, row []any) any {
			v := a.eval(r, row)
			if v == nil {
				return nil
			}
			return f(v)
		}}
	}
}

// stringArg casts args[i] to STRING as the graph engine's function binding does
// (measured: upper(1) is UPPER(CAST(1, STRING))); a node, rel or path is
// refused.
func stringArg(name string, args []*cexpr, i int) {
	a := args[i]
	if a.k == tNode || a.k == tRel || a.k == tRecRel || a.k == tID {
		fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s)\nExpected: (STRING) -> STRING", name, a.k)
	}
	args[i] = castTo(a, tString)
}

// stringUnary is a function of one string. Its result is at most a few
// times its argument (a rune slice is four bytes a character), which it
// checks against the pool before building.
func stringUnary(name string, f func(s string) any, k kind) func(*binder, []*cexpr) *cexpr {
	return func(b *binder, args []*cexpr) *cexpr {
		stringArg(name, args, 0)
		a := args[0]
		return &cexpr{k: k, eval: func(r *runner, row []any) any {
			v := a.eval(r, row)
			if v == nil {
				return nil
			}
			s := v.(string)
			r.work(len(s))
			r.checkTransient(4 * int64(len(s)))
			return f(s)
		}}
	}
}

var scalarFuncs map[string]scalarFunc

func init() {
	lower := scalarFunc{1, 1, stringUnary("LOWER", func(s string) any { return strings.ToLower(s) }, tString)}
	upper := scalarFunc{1, 1, stringUnary("UPPER", func(s string) any { return strings.ToUpper(s) }, tString)}
	scalarFuncs = map[string]scalarFunc{
		"LOWER": lower, "UPPER": upper,
		"TRIM":    {1, 1, stringUnary("TRIM", func(s string) any { return strings.TrimSpace(s) }, tString)},
		"LTRIM":   {1, 1, stringUnary("LTRIM", func(s string) any { return strings.TrimLeft(s, " \t\n\r") }, tString)},
		"RTRIM":   {1, 1, stringUnary("RTRIM", func(s string) any { return strings.TrimRight(s, " \t\n\r") }, tString)},
		"REVERSE": {1, 1, stringUnary("REVERSE", reverseString, tString)},
		"SIZE":    {1, 1, bindSize},
		"LENGTH":  {1, 1, bindLength},
		"COALESCE": {1, -1, func(_ *binder, args []*cexpr) *cexpr {
			k := unify(args, unifyList)
			return &cexpr{k: k, eval: func(r *runner, row []any) any {
				for _, a := range args {
					if v := a.eval(r, row); v != nil {
						return v
					}
				}
				return nil
			}}
		}},
		"STARTS_WITH": {2, 2, func(_ *binder, a []*cexpr) *cexpr {
			return stringFunc("STARTS_WITH", a[0], a[1], func(x, y string) any { return strings.HasPrefix(x, y) })
		}},
		"ENDS_WITH": {2, 2, func(_ *binder, a []*cexpr) *cexpr {
			return stringFunc("ENDS_WITH", a[0], a[1], func(x, y string) any { return strings.HasSuffix(x, y) })
		}},
		"CONTAINS": {2, 2, func(_ *binder, a []*cexpr) *cexpr {
			return stringFunc("CONTAINS", a[0], a[1], func(x, y string) any { return strings.Contains(x, y) })
		}},
		"LIST_CONTAINS": {2, 2, func(_ *binder, a []*cexpr) *cexpr { return inList(a[1], a[0]) }},
		"LABEL":         {1, 1, bindLabel},
		"ID":            {1, 1, bindID},
		"NODES":         {1, 1, bindPathList(true)},
		"RELS":          {1, 1, bindPathList(false)},
		"ABS": {1, 1, numericUnary("ABS", func(v any) any {
			switch n := v.(type) {
			case float64:
				return math.Abs(n)
			case float32:
				return float32(math.Abs(float64(n)))
			case int32:
				if n < 0 {
					return -n
				}
				return n
			}
			switch x := v.(type) {
			case uint8, uint16, uint32, uint64:
				return v
			case *big.Int:
				return new(big.Int).Abs(x)
			}
			n, k := toInt64(v), kindOf(v)
			if n >= 0 {
				return v
			}
			if n == math.MinInt64 || !fits(-n, k) {
				fail(ClassRuntime, "Overflow exception: Value %d is not within %s range", n, k)
			}
			return narrow(-n, k)
		}, false)},
		"FLOOR": {1, 1, numericUnary("FLOOR", func(v any) any { return math.Floor(toFloat(v)) }, true)},
		"CEIL":  {1, 1, numericUnary("CEIL", func(v any) any { return math.Ceil(toFloat(v)) }, true)},
		"CONCAT": {1, -1, func(_ *binder, args []*cexpr) *cexpr {
			for i := range args {
				stringArg("CONCAT", args, i)
			}
			return &cexpr{k: tString, eval: func(r *runner, row []any) any {
				parts := make([]string, 0, len(args))
				n := int64(0)
				for _, a := range args {
					if v := a.eval(r, row); v != nil {
						parts = append(parts, v.(string))
						n += int64(len(v.(string)))
					}
				}
				r.checkTransient(n)
				return strings.Join(parts, "")
			}}
		}},
		"SUBSTR":        {3, 3, bindSubstring},
		"LEFT":          {2, 2, bindLeftRight(true)},
		"ROUND":         {2, 2, bindRound},
		"SQRT":          {1, 1, numericUnary("SQRT", func(v any) any { return math.Sqrt(toFloat(v)) }, true)},
		"RANGE":         {2, 3, bindRange},
		"REPEAT":        {2, 2, bindRepeat},
		"TO_STRING":     {1, 1, bindToString},
		"TO_INT64":      {1, 1, bindToInt64},
		"REPLACE":       {3, 3, bindReplace},
		"STRING_SPLIT":  {2, 2, bindStringSplit},
		"IFNULL":        {2, 2, bindIfNull},
		"LIST_CONCAT":   {2, 2, bindListConcat},
		"LIST_DISTINCT": {1, 1, bindListDistinct},
		"RIGHT":         {2, 2, bindLeftRight(false)},
		"PROPERTIES":    {2, 2, bindProperties},
	}
	addListFuncs(scalarFuncs)
	addLibFuncs(scalarFuncs)
	addTimeFuncs(scalarFuncs)
}

func reverseString(s string) any {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

func numericUnary(name string, f func(any) any, double bool) func(*binder, []*cexpr) *cexpr {
	return func(b *binder, args []*cexpr) *cexpr {
		a := args[0]
		if !a.k.numeric() && a.k != tAny {
			fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s)", name, a.k)
		}
		k := a.k
		if double {
			k = tDouble
		}
		return unary(k, f)(b, args)
	}
}

func bindSize(_ *binder, args []*cexpr) *cexpr {
	if k := args[0].k; k != tList && k != tStruct && k != tAny && k != tNode && k != tRel && k != tRecRel {
		stringArg("SIZE", args, 0)
	}
	a := args[0]
	if a.k != tList && a.k != tString && a.k != tStruct && a.k != tAny {
		fail(ClassRejected, "Binder exception: Function SIZE did not receive correct arguments:\nActual:   (%s)\nExpected: (LIST) -> INT64\n          (ARRAY) -> INT64\n          (MAP) -> INT64\n          (STRING) -> INT64\n", a.k)
	}
	return unary(tInt64, func(v any) any {
		switch x := v.(type) {
		case *listVal:
			return int64(len(x.items))
		case string:
			return int64(utf8.RuneCountInString(x))
		case *structVal:
			return int64(len(x.keys))
		}
		return nil
	})(nil, args)
}

func bindLength(_ *binder, args []*cexpr) *cexpr {
	a := args[0]
	switch a.k {
	case tRecRel:
		e := unary(tInt64, func(v any) any { return int64(len(v.(*pathVal).rels)) })(nil, args)
		if a.v != nil && a.v.recLen != "" {
			e.name = nameOf(a.v.recLen)
		}
		return e
	case tAny:
		return unary(tInt64, func(v any) any { return int64(len(v.(*pathVal).rels)) })(nil, args)
	}
	fail(ClassRejected, "Binder exception: Function LENGTH did not receive correct arguments:\nActual:   (%s)", a.k)
	return nil
}

// bindLabel is label(n): the table name. The dialect names it LABEL(n._ID,[…]),
// listing the candidate tables at their table ids, blank elsewhere.
func bindLabel(b *binder, args []*cexpr) *cexpr {
	a := args[0]
	if a.k == tAny {
		return constExpr(nil, tAny, "") // measured: labels(null)
	}
	if a.k != tNode && a.k != tRel {
		fail(ClassRejected, "Binder exception: Function LABEL did not receive correct arguments:\nActual:   (%s)", a.k)
	}
	node := a.k == tNode
	tables := allTables(b.cat, node)
	if a.v != nil && a.v.tables != nil {
		tables = a.v.tables
	}
	var maxID uint64
	ids := map[uint64]string{}
	for _, t := range tables {
		var name string
		var id uint64
		if node {
			name, id = b.cat.nodes[t].name, b.cat.nodes[t].tableID
		} else {
			name, id = b.cat.rels[t].name, b.cat.rels[t].tableID
		}
		ids[id] = name
		maxID = max(maxID, id)
	}
	parts := make([]string, maxID+1)
	for id, n := range ids {
		parts[id] = n
	}
	e := unary(tString, func(v any) any { return b.labelOf(v) })(b, args)
	e.name = nameOf("LABEL(", idName(a), ",["+strings.Join(parts, ",")+"])")
	if len(tables) == 1 {
		// One candidate table folds to its name (measured: labels(a) of
		// (a:Asset) is the column Asset).
		e.name = nameOf(ids[maxID])
	}
	return e
}

// labelOf is a node's or rel's table name.
func (b *binder) labelOf(v any) any {
	switch x := v.(type) {
	case nodeRef:
		return b.cat.nodes[x.t].name
	case relRef:
		return b.cat.rels[x.t].name
	}
	return nil
}

func bindID(b *binder, args []*cexpr) *cexpr {
	a := args[0]
	if a.k != tNode && a.k != tRel {
		fail(ClassRejected, "Binder exception: Function ID did not receive correct arguments:\nActual:   (%s)", a.k)
	}
	cv := converter{cat: b.cat}
	e := unary(tID, func(v any) any {
		switch x := v.(type) {
		case nodeRef:
			return cv.id(b.cat.nodes[x.t].tableID, uint64(x.row))
		case relRef:
			return cv.id(b.cat.rels[x.t].tableID, uint64(x.edge))
		}
		return nil
	})(b, args)
	e.name = idName(a)
	return e
}

func bindPathList(nodes bool) func(*binder, []*cexpr) *cexpr {
	return func(b *binder, args []*cexpr) *cexpr {
		a := args[0]
		if a.k != tRecRel && a.k != tAny {
			fail(ClassRejected, "Binder exception: Function NODES did not receive correct arguments:\nActual:   (%s)", a.k)
		}
		k := tRel
		if nodes {
			k = tNode
		}
		elemSet := 0
		if a.v != nil && a.v.recLen == a.v.name+"._LENGTH" {
			elemSet = a.v.set + 1
			if nodes {
				elemSet = a.v.midSet + 1
			}
		}
		return &cexpr{k: tList, elem: k, elemSet: elemSet, eval: func(r *runner, row []any) any {
			v := a.eval(r, row)
			if v == nil {
				return nil
			}
			p := v.(*pathVal)
			// Each item is a slot and its boxed ref.
			r.checkTransient(slotsBytes(len(p.nodes)+len(p.rels)) + nodeBytes*int64(len(p.nodes)) + relBytes*int64(len(p.rels)))
			if nodes {
				out := make([]any, len(p.nodes))
				for i, n := range p.nodes {
					out[i] = n
				}
				return flatList(out)
			}
			out := make([]any, len(p.rels))
			for i, x := range p.rels {
				out[i] = x
			}
			return flatList(out)
		}}
	}
}

func bindSubstring(_ *binder, args []*cexpr) *cexpr {
	stringArg("SUBSTRING", args, 0)
	s, start, n := args[0], args[1], args[2]
	return &cexpr{k: tString, name: nameOf("SUBSTR(", s.name, ",", start.name, ",", n.name, ")"), eval: func(r *runner, row []any) any {
		sv, st, ln := s.eval(r, row), start.eval(r, row), n.eval(r, row)
		if sv == nil || st == nil || ln == nil {
			return nil
		}
		str := sv.(string)
		r.work(len(str))
		from := toInt64(st) - 1 // The dialect positions are 1-based
		if from < 0 {
			return "" // measured: substring('hello', 0, 2) and (-2, 2) are ""
		}
		count := int64(utf8.RuneCountInString(str))
		n := toInt64(ln)
		if from >= count || n <= 0 {
			return ""
		}
		return runeRange(str, from, from+min(n, count-from))
	}}
}

func bindLeftRight(left bool) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		stringArg("LEFT", args, 0)
		s, n := args[0], args[1]
		return &cexpr{k: tString, eval: func(r *runner, row []any) any {
			sv, nv := s.eval(r, row), n.eval(r, row)
			if sv == nil || nv == nil {
				return nil
			}
			str := sv.(string)
			r.work(len(str))
			count := int64(utf8.RuneCountInString(str))
			k := toInt64(nv)
			if k < 0 {
				// A negative count drops that many from the other end
				// (measured: left('hello', -2) is "hel").
				k = max(count+k, 0)
			}
			k = min(k, count)
			if left {
				return runeRange(str, 0, k)
			}
			return runeRange(str, count-k, count)
		}}
	}
}

// lengthName is the dialect's name for length() of a path with fixed hops and
// variable-length rels.
func lengthName(fixed int, recNames []string) string {
	if len(recNames) == 0 {
		return strconv.Itoa(fixed)
	}
	name := strconv.Itoa(fixed)
	for _, r := range recNames {
		name = "+(" + name + "," + r + "._LENGTH)"
	}
	return name
}
