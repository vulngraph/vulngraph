package graphnative

// funcs_lib.go — the dialect's string, regular-expression, math, bitwise and
// type functions, with the names and NULL handling measured on the graph engine.

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"math/rand/v2"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

// libAliases are alternative names the graph engine binds to, and names columns by,
// one function (measured: prefix('abc','ab') is STARTS_WITH(abc,ab)).
var libAliases = map[string]string{
	"PREFIX": "STARTS_WITH", "SUFFIX": "ENDS_WITH", "STRING_TO_ARRAY": "STRING_SPLIT", "STR_SPLIT": "STRING_SPLIT",
	"CEILING": "CEIL", "LOG10": "LOG", "LABELS": "LABEL", "DATEPART": "DATE_PART", "DATETRUNC": "DATE_TRUNC",
}

func addLibFuncs(m map[string]scalarFunc) {
	for name, f := range map[string]func(float64) float64{
		"SIN": math.Sin, "COS": math.Cos, "TAN": math.Tan, "ASIN": math.Asin, "ACOS": math.Acos, "ATAN": math.Atan,
		"COT": func(x float64) float64 { return 1 / math.Tan(x) }, "CBRT": math.Cbrt, "GAMMA": math.Gamma,
		"LGAMMA": func(x float64) float64 { v, _ := math.Lgamma(x); return v }, "LN": math.Log, "LOG": math.Log10,
		"LOG2": math.Log2, "DEGREES": func(x float64) float64 { return x * 180 / math.Pi },
		"RADIANS": func(x float64) float64 { return x * math.Pi / 180 }, "EVEN": even, "SQRT": math.Sqrt,
	} {
		m[name] = scalarFunc{1, 1, doubleFunc(name, func(v []float64) float64 { return f(v[0]) })}
	}
	m["ATAN2"] = scalarFunc{2, 2, doubleFunc("ATAN2", func(v []float64) float64 { return math.Atan2(v[0], v[1]) })}
	m["POW"] = scalarFunc{2, 2, func(b *binder, args []*cexpr) *cexpr {
		e := doubleFunc("POW", func(v []float64) float64 { return math.Pow(v[0], v[1]) })(b, args)
		e.name = "^(" + args[0].name + "," + args[1].name + ")" // measured: pow is the ^ operator
		return e
	}}
	m["PI"] = scalarFunc{0, 0, func(*binder, []*cexpr) *cexpr {
		return &cexpr{k: tDouble, eval: func(*runner, []any) any { return math.Pi }}
	}}
	m["SIGN"] = scalarFunc{1, 1, numericUnary("SIGN", func(v any) any {
		f := toFloat(v)
		switch {
		case f > 0:
			return int64(1)
		case f < 0:
			return int64(-1)
		}
		return int64(0)
	}, false)}
	m["FACTORIAL"] = scalarFunc{1, 1, bindFactorial}
	for name, op := range map[string]func(x, y int64) int64{
		"BITWISE_AND": func(x, y int64) int64 { return x & y }, "BITWISE_OR": func(x, y int64) int64 { return x | y },
		"BITWISE_XOR": func(x, y int64) int64 { return x ^ y },
		// C++ shifts by the count modulo 64 (measured: 1 << 64 is 1).
		"BITSHIFT_LEFT": func(x, y int64) int64 { return x << (y & 63) }, "BITSHIFT_RIGHT": func(x, y int64) int64 { return x >> (y & 63) },
	} {
		m[name] = scalarFunc{2, 2, bitwiseFunc(name, op)}
	}
	m["LPAD"] = scalarFunc{3, 3, bindPad(true)}
	m["RPAD"] = scalarFunc{3, 3, bindPad(false)}
	m["INITCAP"] = scalarFunc{1, 1, stringUnary("INITCAP", initcap, tString)}
	m["MD5"] = scalarFunc{1, 1, stringUnary("MD5", func(s string) any { h := md5.Sum([]byte(s)); return hex.EncodeToString(h[:]) }, tString)}
	m["SHA256"] = scalarFunc{1, 1, stringUnary("SHA256", func(s string) any { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }, tString)}
	m["CONCAT_WS"] = scalarFunc{2, -1, bindConcatWS}
	m["SPLIT_PART"] = scalarFunc{3, 3, bindSplitPart}
	m["LEVENSHTEIN"] = scalarFunc{2, 2, bindLevenshtein}
	m["REGEXP_FULL_MATCH"] = scalarFunc{2, 2, func(_ *binder, a []*cexpr) *cexpr { return regexMatch(a[0], a[1]) }}
	m["REGEXP_MATCHES"] = scalarFunc{2, 2, regexFunc("REGEXP_MATCHES", tBool, func(re *regexp.Regexp, s string, _ []any) any { return re.MatchString(s) })}
	m["REGEXP_REPLACE"] = scalarFunc{3, 4, regexFunc("REGEXP_REPLACE", tString, regexReplace)}
	m["REGEXP_EXTRACT"] = scalarFunc{2, 3, regexFunc("REGEXP_EXTRACT", tString, regexExtract)}
	m["REGEXP_EXTRACT_ALL"] = scalarFunc{2, 3, regexFunc("REGEXP_EXTRACT_ALL", tList, regexExtractAll)}
	m["REGEXP_SPLIT_TO_ARRAY"] = scalarFunc{2, 2, regexFunc("REGEXP_SPLIT_TO_ARRAY", tList, func(re *regexp.Regexp, s string, _ []any) any {
		return stringsToList(re.Split(s, -1))
	})}
	m["TYPEOF"] = scalarFunc{1, 1, bindTypeOf}
	m["NULLIF"] = scalarFunc{2, 2, bindNullIf}
	m["CONSTANT_OR_NULL"] = scalarFunc{2, 2, func(_ *binder, a []*cexpr) *cexpr {
		return &cexpr{k: a[0].k, elem: a[0].elem, eval: func(r *runner, row []any) any {
			if a[1].eval(r, row) == nil {
				return nil
			}
			return a[0].eval(r, row)
		}}
	}}
	m["ERROR"] = scalarFunc{1, 1, func(_ *binder, a []*cexpr) *cexpr {
		return nullable(tAny, a, func(_ *runner, v []any) any {
			fail(ClassRuntime, "Runtime exception: %s", valueString(v[0]))
			return nil
		})
	}}
	m["STRUCT_EXTRACT"] = scalarFunc{2, 2, bindStructExtract}
	// count_if is scalar on the graph engine, a UINT8 per row (measured: 0x1 for a
	// true argument, 0x0 otherwise), not an aggregate.
	m["COUNT_IF"] = scalarFunc{1, 1, func(_ *binder, a []*cexpr) *cexpr {
		requireBool(a[0])
		return &cexpr{k: tUInt8, eval: func(r *runner, row []any) any {
			switch a[0].eval(r, row) {
			case true:
				return uint8(1)
			case nil:
				return nil
			}
			return uint8(0)
		}}
	}}
	m["RANDOM"] = scalarFunc{0, 0, func(*binder, []*cexpr) *cexpr {
		return &cexpr{k: tDouble, eval: func(*runner, []any) any { return rand.Float64() }}
	}}
	m["KEYS"] = scalarFunc{1, 1, bindKeys}
	m["START_NODE"] = scalarFunc{1, 1, bindEndNode(true)}
	m["END_NODE"] = scalarFunc{1, 1, bindEndNode(false)}
	for name, k := range map[string]kind{"TO_DOUBLE": tDouble, "TO_FLOAT": tFloat, "TO_INT32": tInt32, "TO_INT16": tInt16,
		"TO_INT8": tInt8, "TO_UINT8": tUInt8, "TO_UINT16": tUInt16, "TO_UINT32": tUInt32, "TO_UINT64": tUInt64,
		"TO_INT128": tInt128, "TO_BOOL": tBool, "TO_SERIAL": tInt64} {
		m[name] = scalarFunc{1, 1, func(_ *binder, a []*cexpr) *cexpr {
			return nullable(k, a, func(_ *runner, v []any) any { return castValue(v[0], k) })
		}}
	}
}

// doubleFunc is a DOUBLE function of DOUBLE arguments; integers are cast
// (measured: SIN(CAST(0, DOUBLE))).
func doubleFunc(name string, f func([]float64) float64) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		for i, a := range args {
			if !a.k.numeric() && a.k != tAny {
				fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s)\nExpected: (DOUBLE) -> DOUBLE\n", name, typeName(a))
			}
			args[i] = castTo(a, tDouble)
		}
		return nullable(tDouble, args, func(_ *runner, v []any) any {
			fs := make([]float64, len(v))
			for i, x := range v {
				fs[i] = toFloat(x)
			}
			return f(fs)
		})
	}
}

// even rounds away from zero to an even integer (measured: even(3) is 4,
// even(-3.5) is -4).
func even(x float64) float64 {
	v := math.Ceil(math.Abs(x))
	if math.Mod(v, 2) != 0 {
		v++
	}
	return math.Copysign(v, x)
}

// bindFactorial is n!: INT64 arithmetic that wraps, and 1 for n < 2
// (measured: factorial(21) wraps, factorial(-1) is 1).
func bindFactorial(_ *binder, args []*cexpr) *cexpr {
	if !args[0].k.numeric() && args[0].k != tAny {
		fail(ClassRejected, "Binder exception: Function FACTORIAL did not receive correct arguments:\nActual:   (%s)\nExpected: (INT64) -> INT64\n", typeName(args[0]))
	}
	args[0] = castTo(args[0], tInt64)
	return nullable(tInt64, args, func(r *runner, v []any) any {
		n, out := toInt64(v[0]), int64(1)
		for i := int64(2); i <= n; i++ {
			r.tick()
			out *= i
		}
		return out
	})
}

func bitwiseFunc(name string, op func(x, y int64) int64) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		for i, a := range args {
			if a.k != tAny && a.k != tInt32 && a.k != tInt64 {
				fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s,%s)\nExpected: (INT64,INT64) -> INT64\n", name, typeName(args[0]), typeName(args[1]))
			}
			args[i] = castTo(a, tInt64)
		}
		return nullable(tInt64, args, func(_ *runner, v []any) any { return op(toInt64(v[0]), toInt64(v[1])) })
	}
}

// bindPad is LPAD(s, n, p) and RPAD(s, n, p): s padded with p to n
// characters, or cut to n (measured: lpad('abc', 2, 'x') is "ab").
func bindPad(left bool) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		stringArg("LPAD", args, 0)
		stringArg("LPAD", args, 2)
		return nullable(tString, args, func(r *runner, v []any) any {
			s, n, p := []rune(v[0].(string)), int(toInt64(v[1])), []rune(v[2].(string))
			if n <= 0 {
				return ""
			}
			if n <= len(s) {
				return string(s[:n])
			}
			if len(p) == 0 {
				return string(s)
			}
			r.checkTransient(n * 4)
			pad := make([]rune, 0, n-len(s))
			for len(pad) < n-len(s) {
				pad = append(pad, p[len(pad)%len(p)])
			}
			if left {
				return string(pad) + string(s)
			}
			return string(s) + string(pad)
		})
	}
}

// initcap upper-cases the first character and lower-cases the rest
// (measured: "hello WORLD" is "Hello world").
func initcap(s string) any {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return ""
	}
	return string(unicode.ToUpper(r)) + strings.ToLower(s[n:])
}

// bindConcatWS is CONCAT_WS(sep, s…): the non-NULL strings joined; a NULL
// separator is NULL.
func bindConcatWS(_ *binder, args []*cexpr) *cexpr {
	for i := range args {
		stringArg("CONCAT_WS", args, i)
	}
	return &cexpr{k: tString, eval: func(r *runner, row []any) any {
		sep := args[0].eval(r, row)
		if sep == nil {
			return nil
		}
		var parts []string
		for _, a := range args[1:] {
			if v := a.eval(r, row); v != nil {
				parts = append(parts, v.(string))
			}
		}
		return strings.Join(parts, sep.(string))
	}}
}

// bindSplitPart is SPLIT_PART(s, sep, i): the 1-based i-th part, "" out of
// range.
func bindSplitPart(_ *binder, args []*cexpr) *cexpr {
	stringArg("SPLIT_PART", args, 0)
	stringArg("SPLIT_PART", args, 1)
	return nullable(tString, args, func(_ *runner, v []any) any {
		parts := strings.Split(v[0].(string), v[1].(string))
		i := toInt64(v[2])
		if i < 1 || i > int64(len(parts)) {
			return ""
		}
		return parts[i-1]
	})
}

func bindLevenshtein(_ *binder, args []*cexpr) *cexpr {
	stringArg("LEVENSHTEIN", args, 0)
	stringArg("LEVENSHTEIN", args, 1)
	return nullable(tInt64, args, func(r *runner, v []any) any {
		a, b := []rune(v[0].(string)), []rune(v[1].(string))
		r.checkTransient(16 * (len(b) + 1))
		prev := make([]int, len(b)+1)
		for j := range prev {
			prev[j] = j
		}
		for i := 1; i <= len(a); i++ {
			r.tick()
			cur := make([]int, len(b)+1)
			cur[0] = i
			for j := 1; j <= len(b); j++ {
				cost := 1
				if a[i-1] == b[j-1] {
					cost = 0
				}
				cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			}
			prev = cur
		}
		return int64(prev[len(b)])
	})
}

// regexFunc binds a function of a string, a pattern and options. the dialect's
// patterns are RE2, as Go's are.
func regexFunc(name string, k kind, f func(re *regexp.Regexp, s string, opts []any) any) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		stringArg(name, args, 0)
		stringArg(name, args, 1)
		e := nullable(k, args, func(_ *runner, v []any) any {
			re, err := regexp.Compile(v[1].(string))
			if err != nil {
				fail(ClassRuntime, "Runtime exception: invalid regular expression %q", v[1])
			}
			return f(re, v[0].(string), v[2:])
		})
		if k == tList {
			e.elem = tString
		}
		return e
	}
}

// regexReplace replaces the first match, or every match with the 'g'
// option; \1 in the replacement is a group.
func regexReplace(re *regexp.Regexp, s string, opts []any) any {
	rep := regexp.MustCompile(`\\(\d)`).ReplaceAllString(opts[0].(string), "$${$1}")
	if len(opts) > 1 && strings.Contains(valueString(opts[1]), "g") {
		return re.ReplaceAllString(s, rep)
	}
	loc := re.FindStringSubmatchIndex(s)
	if loc == nil {
		return s
	}
	return s[:loc[0]] + string(re.ExpandString(nil, rep, s, loc)) + s[loc[1]:]
}

func regexGroup(opts []any) int {
	if len(opts) > 0 {
		return int(toInt64(opts[0]))
	}
	return 0
}

// regexExtract is the first match's group, "" without a match (measured).
func regexExtract(re *regexp.Regexp, s string, opts []any) any {
	m := re.FindStringSubmatch(s)
	g := regexGroup(opts)
	if m == nil || g >= len(m) {
		return ""
	}
	return m[g]
}

func regexExtractAll(re *regexp.Regexp, s string, opts []any) any {
	g := regexGroup(opts)
	out := []any{}
	for _, m := range re.FindAllStringSubmatch(s, -1) {
		if g < len(m) {
			out = append(out, m[g])
		}
	}
	return out
}

func stringsToList(parts []string) []any {
	out := make([]any, len(parts))
	for i, p := range parts {
		out[i] = p
	}
	return out
}

// failUntypedNull refuses a NULL literal where the graph engine cannot type the
// function's result, as an engine failure (measured: nullif(null, 1) and
// to_string(null) fail with this message).
func failUntypedNull(a *cexpr) {
	if a.k == tAny && a.konst {
		fail(ClassRuntime, "Runtime exception: Trying to a create a vector with ANY type. This should not happen. Data type is expected to be resolved during binding.")
	}
}

// bindTypeOf is TYPEOF(x): the dialect's name for x's type (measured: INT64[],
// NODE, RECURSIVE_REL, NULL for an untyped NULL).
func bindTypeOf(_ *binder, args []*cexpr) *cexpr {
	a := args[0]
	name := typeName(a)
	if a.k == tAny {
		name = "NULL"
	}
	return &cexpr{k: tString, eval: func(r *runner, row []any) any {
		v := a.eval(r, row)
		if l, ok := v.([]any); ok {
			return listTypeName(l, a.elem)
		}
		if sv, ok := v.(*structVal); ok {
			parts := make([]string, len(sv.keys))
			for i, k := range sv.keys {
				parts[i] = k + " " + kindOf(sv.vals[i]).String()
			}
			return "STRUCT(" + strings.Join(parts, ", ") + ")"
		}
		return name
	}}
}

// bindNullIf is NULLIF(a, b), which the graph engine rewrites to a CASE and names
// so (measured: CASE WHEN EQUALS(1,1) THEN  ELSE 1).
// listTypeName is a list value's the dialect type: its first non-NULL element's,
// with [] for each level; an empty list is INT64[] (measured).
func listTypeName(l []any, elem kind) string {
	for _, e := range l {
		if inner, ok := e.([]any); ok {
			return listTypeName(inner, tAny) + "[]"
		}
		if e != nil {
			return kindOf(e).String() + "[]"
		}
	}
	if elem == tAny || elem == tList {
		return "INT64[]"
	}
	return elem.String() + "[]"
}

func bindNullIf(_ *binder, args []*cexpr) *cexpr {
	failUntypedNull(args[0])
	k := unify(args, unifyList)
	return &cexpr{k: k, name: "CASE WHEN EQUALS(" + args[0].name + "," + args[1].name + ") THEN  ELSE " + args[0].name, eval: func(r *runner, row []any) any {
		a := args[0].eval(r, row)
		if compareOp(cypher.OpEq, a, args[1].eval(r, row)) == true {
			return nil
		}
		return a
	}}
}

// bindStructExtract is STRUCT_EXTRACT(s, 'k'); a field the struct does not
// have is refused when its fields are known.
func bindStructExtract(b *binder, args []*cexpr) *cexpr {
	key, ok := args[1].val.(string)
	if !args[1].konst || !ok {
		fail(ClassRejected, "Binder exception: Key name for struct/union extract must be STRING literal.")
	}
	if args[0].fields != nil {
		found := false
		for _, f := range args[0].fields {
			found = found || f == key
		}
		if !found {
			fail(ClassRejected, "Binder exception: Invalid struct field name: %s.", key)
		}
	}
	s := args[0]
	return &cexpr{k: tAny, name: "STRUCT_EXTRACT(" + s.name + "," + key + ")", eval: func(r *runner, row []any) any {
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

// bindKeys is KEYS(n): n's property names, which the graph engine folds to a
// literal and names by (measured: [id,name,…]).
func bindKeys(b *binder, args []*cexpr) *cexpr {
	a := args[0]
	if a.k == tAny {
		return constExpr(nil, tAny, "")
	}
	if (a.k != tNode && a.k != tRel) || a.v == nil {
		fail(ClassRejected, "Binder exception: Function KEYS did not receive correct arguments:\nActual:   (%s)\nExpected: (NODE) -> STRING[]\n          (REL) -> STRING[]\n", typeName(a))
	}
	names := b.sets.list[a.v.set].names
	e := constExpr(stringsToList(names), tList, "["+strings.Join(names, ",")+"]")
	e.elem = tString
	return e
}

// bindEndNode is START_NODE(r) and END_NODE(r): the rel's FROM or TO node,
// named by the pattern variable at that end (measured: a, b).
func bindEndNode(start bool) func(*binder, []*cexpr) *cexpr {
	return func(b *binder, args []*cexpr) *cexpr {
		a := args[0]
		if a.k != tRel {
			fail(ClassRejected, "Binder exception: Function START_NODE did not receive correct arguments:\nActual:   (%s)\nExpected: (REL) -> NODE\n", typeName(a))
		}
		name := ""
		if a.v != nil {
			name = a.v.ends[1]
			if start {
				name = a.v.ends[0]
			}
		}
		// The end is its pattern variable to the graph engine: named, typed and
		// rendered as it (measured: id(start_node(r)) is a._ID).
		v, ok := b.sc.vars[name]
		if !ok {
			v = &varInfo{name: name, k: tNode, tables: allTables(b.cat, true), set: b.sets.intern(b.cat, true, allTables(b.cat, true))}
		}
		set := v.set
		return &cexpr{k: tNode, name: name, v: v, eval: func(r *runner, row []any) any {
			e, ok := a.eval(r, row).(relRef)
			if !ok {
				return nil
			}
			src, dst := relEnds(r.snap, r.cat, e)
			n := dst
			if start {
				n = src
			}
			n.set = set
			return n
		}}
	}
}
