package graphparity

import "fmt"

// exprFunctions are the dialect function calls over literals, every one either
// engine might implement: the dialect contract is the graph engine's function list.
var exprFunctions = []string{
	"abs(-3)", "ceil(1.5)", "floor(1.5)", "round(1.55, 1)", "sqrt(4.0)", "sign(-3)", "log(10.0)", "pow(2, 3)",
	"lower('Ab')", "upper('ab')", "lcase('A')", "ucase('a')", "toLower('A')", "toUpper('a')", "trim(' a ')",
	"ltrim(' a')", "rtrim('a ')", "left('abc', 2)", "right('abc', 2)", "substring('hello', 2, 3)",
	"reverse('abc')", "repeat('ab', 2)", "size('abc')", "concat('a', 'b')", "contains('abc', 'b')",
	"starts_with('abc', 'a')", "ends_with('abc', 'c')", "prefix('abc', 'a')", "suffix('abc', 'c')",
	"string_split('a,b', ',')", "replace('aab', 'a', 'x')", "regexp_matches('abc', 'b')",
	"to_string(1)", "string(1)", "to_int64('5')", "to_int32('5')", "to_double(1)", "to_float(1)",
	"CAST(1, 'DOUBLE')", "CAST('2' AS INT64)", "coalesce(null, 1)", "ifnull(null, 2)", "nullif(1, 1)",
	"range(1, 5)", "range(1, 10, 3)", "list_concat([1], [2])", "list_sort([3, 1])", "list_reverse([1, 2])",
	"list_distinct([1, 1])", "list_sum([1, 2])", "list_contains([1, 2], 2)", "list_position([1, 2], 2)",
	"list_extract([1, 2, 3], 2)", "list_slice([1, 2, 3], 1, 2)", "list_append([1], 2)", "list_prepend([1], 0)",
	"size([1, 2])", "[1, 2, 3][1:2]", "[1, 2][-1]", "[1, 2][5]", "head([1, 2])", "date('2024-01-02')",
	"current_date() IS NOT NULL", "greatest(1, 2)", "least(1, 2)", "{a: 1}.a", "{a: 1, b: 'x'}",
}

// exprMixes are literals and expressions whose type the engines must infer
// alike: mixed lists, CASE branches of different types, implicit casts.
var exprMixes = []string{
	"[1, 'a']", "[1, true]", "[1, 2.5]", "[1, null]", "[]", "[[1], [2, 3]]",
	"coalesce(1, 2.5)", "coalesce(1.0, 2)", "CASE WHEN true THEN 1 ELSE 2.5 END",
	"CASE WHEN true THEN 1 ELSE 'a' END", "CASE 1 WHEN 1 THEN 'x' END", "1 = 1.0", "1 IN [1, 2.0]",
	"7 / 2", "7.0 / 2", "-7 % 3", "2 ^ 0.5", "1 + 2.5", "'a' + 'b'", "'a' + 1", "true AND null",
	"any(x IN [1, 2] WHERE x > 1)", "all(x IN [1, 2] WHERE x > 1)", "none(x IN [1, 2] WHERE x > 1)",
	"single(x IN [1, 2] WHERE x > 1)", "[x IN [1, 2, 3] | x * 2]", "[x IN [1, 2, 3] WHERE x > 1]",
	"9223372036854775807", "-9223372036854775808", "1.0 / 0", "5 % 0", "'é' < 'z'",
}

// expressions is RETURN (or UNWIND … RETURN) over literal expressions.
func (g *Generator) expressions(p *parts) {
	if g.chance(25) {
		p.unwind = "UNWIND " + []string{"[1, 'a']", "[1, 2.5]", "[3, 1, 2]", "[null, 1]", "['b', 'a']"}[g.pick(5)] + " AS x"
		p.ret = []string{"x"}
		if g.chance(50) {
			p.ret = []string{"x AS x", "count(*) AS n"}
		}
		g.orderAndPage(p, nil, nil)
		return
	}
	for i := range 1 + g.pick(3) {
		pool := exprFunctions
		if g.chance(40) {
			pool = exprMixes
		}
		x := pool[g.pick(len(pool))]
		if g.chance(50) {
			x += fmt.Sprintf(" AS e%d", i)
		}
		p.ret = append(p.ret, x)
	}
}
