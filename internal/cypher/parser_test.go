package cypher

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustParse(t *testing.T, q string) *Query {
	t.Helper()
	ast, err := Parse(q)
	require.NoError(t, err, q)
	return ast
}

// returnExpr parses "RETURN <expr>" and returns the expression.
func returnExpr(t *testing.T, expr string) Expr {
	t.Helper()
	q := mustParse(t, "RETURN "+expr)
	return q.Head.Clauses[0].(*Return).Projection.Items.Items[0].Expr
}

// grammarCoverage is one query per construct the dialect accepts. Every entry
// must parse; print_test.go round-trips them all.
var grammarCoverage = []string{
	// Clauses and query structure.
	"MATCH (n) RETURN n",
	"match (n:Asset) return n limit 10",
	"OPTIONAL MATCH (n:Asset)-[r]->(m) RETURN n, r, m",
	"MATCH (a), (b) MATCH (c) WHERE a.x = c.x RETURN *",
	"MATCH (n) WITH n, n.score AS s ORDER BY s DESC SKIP 1 LIMIT 5 WHERE s > 1 RETURN n",
	"MATCH (n) WITH DISTINCT n.type AS t RETURN t",
	"MATCH (n) WITH * RETURN *, n.id AS id",
	"UNWIND [1, 2, 3] AS x RETURN x",
	"UNWIND $ids AS id MATCH (n {id: id}) RETURN n",
	"WITH 1 AS x MATCH (n) WHERE n.score > x RETURN n",
	"RETURN 1",
	"RETURN 1;",
	"MATCH (n) RETURN DISTINCT n.type ORDER BY n.type ASC, n.id DESCENDING SKIP $s LIMIT 10 + 1",
	"MATCH (n) RETURN n ORDER BY n.a ASCENDING, n.b DESC",
	"MATCH (n:Asset) RETURN n.id AS id UNION MATCH (m:IamRole) RETURN m.id AS id",
	"MATCH (n) RETURN n UNION ALL MATCH (n) RETURN n UNION MATCH (n) RETURN n",
	"MATCH (a)-[r]->(b) HINT (a JOIN r) JOIN b RETURN a",
	"MATCH (a)-[r]->(b) HINT a MULTI_JOIN r MULTI_JOIN b RETURN a",
	"MATCH (n) // trailing comment\nRETURN n",
	"MATCH (n) // CRLF comment\r\nRETURN n // comment at EOF",
	// Patterns.
	"MATCH () RETURN 1",
	"MATCH (:Asset) RETURN 1",
	"MATCH (n:Asset:IamRole) RETURN n",
	"MATCH (n:Asset|IamRole|:Repo) RETURN n",
	"MATCH (n {id: 'x', score: 1 + 2}) RETURN n",
	"MATCH (n {}) RETURN n",
	"MATCH p = (a)-[r:CanAssume]->(b)<-[s:HasRole]-(c)-[t]-(d) RETURN p",
	"MATCH (a)-->(b)<--(c)--(d) RETURN a",
	"MATCH (a)-[]->(b) RETURN b",
	"MATCH (a)-[:A|B|:C]->(b) RETURN b",
	"MATCH (a)-[r:A {k: 1}]->(b) RETURN r",
	"MATCH (a)-[*]->(b) RETURN b",
	"MATCH (a)-[*2]->(b) RETURN b",
	"MATCH (a)-[*1..3]->(b) RETURN b",
	"MATCH (a)-[*2..]->(b) RETURN b",
	"MATCH (a)-[*..4]->(b) RETURN b",
	"MATCH (a)-[:CanAssume*1..4]->(b) RETURN b",
	"MATCH (a)-[r:CanAssume* SHORTEST 1..3]->(b) RETURN r",
	"MATCH (a)-[r* ALL SHORTEST 1..3]->(b) RETURN r",
	"MATCH (a)-[r* WSHORTEST(weight) 1..3]->(b) RETURN r",
	"MATCH (a)-[r* ALL WSHORTEST(weight)]->(b) RETURN r",
	"MATCH (a)-[r* TRAIL 1..3]->(b) RETURN r",
	"MATCH (a)-[r* ACYCLIC ..3]->(b) RETURN r",
	"MATCH (a)-[e*1..3 (r, n | WHERE r.year < 2022 AND n.name <> 'x')]->(b) RETURN e",
	"MATCH (a)-[e*1..3 (r, n | WHERE r.x > 1 | {r.year}, {n.name, n.id})]->(b) RETURN e",
	"MATCH (a)-[e*1..3 (r, n | {}, {n.name})]->(b) RETURN e",
	"MATCH p = shortestPath((a:Asset)-[*..5]-(b:Asset)) RETURN p",
	"MATCH p = allShortestPaths((a)-[*]->(b)) RETURN p",
	"MATCH ((a)-->(b)) RETURN a",
	"MATCH (g:`Group`)-[:AssignedTo]->(ps:PermissionSet) RETURN g.name AS grp",
	"MATCH (n:`Asset Type`) RETURN n.`my property`",
	"MATCH (n:`weird-label`)-[:`HAS ROLE`]->(m) RETURN n, m",
	"MATCH (`n\\`) RETURN 1",
	"MATCH (a)—[r]—⟩(b) RETURN r",
	// Expressions.
	"MATCH (n) WHERE n.id IN $ids RETURN n",
	"MATCH (n) WHERE n.id IN [] RETURN n",
	"MATCH (n) WHERE n.name STARTS WITH 'a' AND n.name ENDS WITH 'z' OR n.name CONTAINS 'q' XOR n.name =~ '.*' RETURN n",
	"MATCH (n) WHERE n.x IS NULL AND n.y IS NOT NULL RETURN n",
	"MATCH (n) WHERE NOT n.a = 1 AND NOT NOT n.b RETURN n",
	"MATCH (n) WHERE n.a <> 1 AND n.b < 2 AND n.c <= 3 AND n.d > 4 AND n.e >= 5 RETURN n",
	"RETURN 1 + 2 - 3 * 4 / 5 % 6 ^ 7, -1, +1, - -1, 5!, 1 | 2 & 3 << 4 >> 5",
	"RETURN true, FALSE, null, 'single', \"double\", 1.5, .5, 1e10, 2.5E-3, $param, $1, $`odd name`",
	"RETURN [1, 'a', [2]], {a: 1, `b c`: 2, 'd': 3}, {}, []",
	"RETURN n.list[0], n.list[1..2], n.list[..2], n.list[1..], n.list[1:2], n.list[:2], n.a.b.c, n.*",
	"RETURN [x IN range(1, 10) WHERE x % 2 = 0 | x * x], [x IN $l WHERE x > 1], [x IN $l | x], [x IN $l]",
	"MATCH (a) RETURN [(a)-[:R]->(b) WHERE b.x > 1 | b.name], [p = (a)-->() | p]",
	"RETURN ALL(x IN [1, 2] WHERE x > 0), ANY(x IN [1] WHERE x = 1), NONE(x IN [] WHERE true), SINGLE(x IN [1] WHERE x = 1)",
	"MATCH (n) RETURN CASE n.public_tier WHEN 2 THEN 3 WHEN 1 THEN 2 ELSE 0 END, CASE WHEN n.a THEN 1 END",
	"MATCH (n) RETURN count(*), count(n), count(DISTINCT n.type), collect(n.id), COUNT(*) AS c",
	"MATCH (n) RETURN label(n), lower(n.name), coalesce(n.a, n.b, 0), `my fn`(1)",
	"RETURN list_transform([1, 2], x -> x + 1), list_reduce([1, 2], (a, b) -> a + b), f(name := 1)",
	"RETURN CAST(1 AS STRING), CAST(n.x AS INT64[]), CAST(n AS DECIMAL(10, 2)), CAST(n AS STRUCT(a INT64, b STRING[])), CAST(n AS MAP(STRING, INT64)), CAST(n, 'INT32')",
	"MATCH (n) WHERE (n)-[:R]->() AND NOT (n)<-[:S]-(:Asset) RETURN n",
	"MATCH (n) WHERE EXISTS { MATCH (n)-[:R]->(m) WHERE m.x = 1 } RETURN COUNT { MATCH (n)--() } AS deg",
	"MATCH (n) WHERE EXISTS { (n)-->() } RETURN n",
	"MATCH (n) WHERE n:Asset OR n:IamRole|Repo RETURN n",
	"MATCH (n) WHERE (n.a + 1) * 2 > 3 RETURN n",
	"MATCH (n) RETURN n.score AS score ORDER BY CASE WHEN score > 1 THEN 0 ELSE 1 END",
	"MATCH (n) WHERE n.offset > 1 AND n.asset_id = 'x' RETURN n.reset_at, n.created_at, n.user, n.callback_url, n._set, n.set1",
	"MATCH (n) RETURN n.type, n.count, n.limit, n.key, n.from, n.to, n.start, n.match AS match",
	"MATCH (n) WHERE n.url = 'https://x/*' AND n.x = \"a // not a comment\" RETURN n",
	`MATCH (n) WHERE n.x = 'tab\there é \U0001F600 \\ \" \'' RETURN n`,
	`MATCH (n) WHERE n.x = 'it\'s DELETE not really' RETURN n`,
	"MATCH (n) WHERE n.name = 'DROP TABLE lb' RETURN n",
	"RETURN -9223372036854775808, 9223372036854775807, 9223372036854775808, -170141183460469231731687303715884105728",
}

func TestParse_GrammarCoverage(t *testing.T) {
	for _, q := range grammarCoverage {
		t.Run(q, func(t *testing.T) { mustParse(t, q) })
	}
}

func TestParse_ExpressionShapes(t *testing.T) {
	tests := []struct{ expr, want string }{
		// Logical and comparison precedence.
		{"a OR b XOR c AND d", "(OR a (XOR b (AND c d)))"},
		{"NOT a = b", "(NOT (= a b))"},
		{"a AND NOT b OR c", "(OR (AND a (NOT b)) c)"},
		{"a = b + c * d", "(= a (+ b (* c d)))"},
		{"1 - 2 - 3", "(- (- 1 2) 3)"},
		{"2 ^ 3 ^ 2", "(^ (^ 2 3) 2)"},
		{"1 | 2 & 3 << 4 + 5", "(| 1 (& 2 (<< 3 (+ 4 5))))"},
		// The dialect: the postfix operators bind tighter than arithmetic.
		{"a + b IN c", "(+ a (IN b c))"},
		{"x IN [1, 2] AND y", "(AND (IN x [1 2]) y)"},
		{"n.name STARTS WITH 'a'", `(STARTS (. n name) "a")`},
		{"a IS NOT NULL = true", "(= (notnull a) true)"},
		{"a IN b IS NULL", "(isnull (IN a b))"},
		{"n.l[1..]", "(slice (. n l) 1 _)"},
		{"n.l[:2]", "(slice (. n l) _ 2)"},
		// Unary minus binds looser than lookups and factorial, tighter than indexing.
		{"-x.y", "(neg (. x y))"},
		{"-x[0]", "(idx (neg x) 0)"},
		{"-3!", "(neg (! 3))"},
		{"-3", "-3"},
		{"-1.5", "-1.5f"},
		{"- 9223372036854775808", "-9223372036854775808"},
		{"-(1)", "(neg 1)"},
		{"- -1", "(neg -1)"},
		{"n:Asset|Repo", "(: n Asset|Repo)"},
		// Comprehensions: [x IN list] alone stays a list literal, as in the dialect.
		{"[x IN l]", "[(IN x l)]"},
		{"[x IN l WHERE x > 1]", "(listcomp x l (> x 1) _)"},
		{"[x IN l | x]", "(listcomp x l _ x)"},
		{"[x IN a WHERE x:A | x]", "(listcomp x a (: x A) x)"},
		{"[(a)-->(b) | b]", "(patcomp  1 _ b)"},
		{"[(a)-->(b)]", "[(pattern 1)]"},
		{"(a)-[:R]->()<-[:S]-(c)", "(pattern 2)"},
		{"(a) - (b)", "(- a b)"},
		{"(a) < 1", "(< a 1)"},
		{"count(*)", "(call count *)"},
		{"count(DISTINCT a.b)", "(call count distinct (. a b))"},
		{"f(x -> x + 1, (a, b) -> a, k := 2)", "(call f (lambda x (+ x 1)) (lambda a,b a) (:= k 2))"},
		{"CAST(x AS int64[])", "(cast x INT64[])"},
		{"CASE WHEN a THEN 1 ELSE 2 END", "(case _ a->1 else 2)"},
		{"CASE x WHEN 1 THEN 2 END", "(case x 1->2 else _)"},
		{"ALL(x IN l WHERE x)", "(quant0 x l x)"},
		{"EXISTS { MATCH (a)-->(b) WHERE b.x }", "(subquery0 1 (. b x))"},
		{"COUNT { MATCH (a)-->(b), (c) }", "(subquery1 2 _)"},
		{"{a: 1, 'b c': 2}", "{a:1 b c:2}"},
		{"$`x y`", "$x y"},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			assert.Equal(t, tt.want, sx(returnExpr(t, tt.expr)))
		})
	}
}

func TestParse_ClauseStructure(t *testing.T) {
	q := mustParse(t, "OPTIONAL MATCH p = (a:Asset {exposed: 1})-[r:A|B*1..3]->(b)<-[:C]-(c) WHERE a.x "+
		"WITH a, count(b) AS n ORDER BY n DESC LIMIT 5 UNWIND [1] AS i RETURN DISTINCT a.id, n "+
		"UNION ALL MATCH (x) RETURN x")
	require.Len(t, q.Head.Clauses, 4)
	m := q.Head.Clauses[0].(*Match)
	assert.True(t, m.Optional)
	part := m.Pattern[0]
	assert.Equal(t, "p", part.Variable)
	require.Len(t, part.Element.Nodes, 3)
	require.Len(t, part.Element.Rels, 2)
	a := part.Element.Nodes[0]
	assert.Equal(t, "a", a.Variable)
	assert.Equal(t, []string{"Asset"}, a.Labels)
	assert.Equal(t, "exposed", a.Properties[0].Key)
	r := part.Element.Rels[0]
	assert.Equal(t, DirectionOut, r.Direction)
	assert.Equal(t, []string{"A", "B"}, r.Types)
	require.NotNil(t, r.Recursive)
	assert.EqualValues(t, 1, *r.Recursive.Min)
	assert.EqualValues(t, 3, *r.Recursive.Max)
	assert.Equal(t, DirectionIn, part.Element.Rels[1].Direction)
	assert.Nil(t, part.Element.Rels[1].Recursive)

	w := q.Head.Clauses[1].(*With)
	assert.Equal(t, "n", w.Projection.Items.Items[1].Alias)
	assert.Equal(t, "count(b)", w.Projection.Items.Items[1].Text)
	assert.True(t, w.Projection.OrderBy[0].Desc)
	assert.Equal(t, "5", sx(w.Projection.Limit))
	assert.Equal(t, "i", q.Head.Clauses[2].(*Unwind).Variable)
	ret := q.Head.Clauses[3].(*Return)
	assert.True(t, ret.Projection.Distinct)
	assert.Equal(t, "a.id", ret.Projection.Items.Items[0].Text)
	require.Len(t, q.Unions, 1)
	assert.True(t, q.Unions[0].All)
}

func TestParse_RecursiveForms(t *testing.T) {
	i := func(n int64) *int64 { return &n }
	tests := []struct {
		rel  string
		want Recursive
	}{
		{"*", Recursive{}},
		{"*..", Recursive{}},
		{"*3", Recursive{Min: i(3), Max: i(3)}},
		{"*2..", Recursive{Min: i(2)}},
		{"*..4", Recursive{Max: i(4)}},
		{"* SHORTEST 1..3", Recursive{Kind: RecursiveShortest, Min: i(1), Max: i(3)}},
		{"* ALL SHORTEST", Recursive{Kind: RecursiveAllShortest}},
		{"* WSHORTEST(w) 2", Recursive{Kind: RecursiveWShortest, WeightProperty: "w", Min: i(2), Max: i(2)}},
		{"* ALL WSHORTEST(w)", Recursive{Kind: RecursiveAllWShortest, WeightProperty: "w"}},
		{"* TRAIL", Recursive{Kind: RecursiveTrail}},
		{"* ACYCLIC 1..2", Recursive{Kind: RecursiveAcyclic, Min: i(1), Max: i(2)}},
	}
	for _, tt := range tests {
		t.Run(tt.rel, func(t *testing.T) {
			q := mustParse(t, "MATCH (a)-["+tt.rel+"]->(b) RETURN b")
			got := q.Head.Clauses[0].(*Match).Pattern[0].Element.Rels[0].Recursive
			require.NotNil(t, got)
			assert.Equal(t, tt.want, *got)
		})
	}
	q := mustParse(t, "MATCH (a)-[*1..2 (r, n | WHERE r.x | {r.a}, {n.b})]->(b) RETURN b")
	f := q.Head.Clauses[0].(*Match).Pattern[0].Element.Rels[0].Recursive.Filter
	require.NotNil(t, f)
	assert.Equal(t, "r", f.RelVariable)
	assert.Equal(t, "n", f.NodeVariable)
	assert.Equal(t, "(. r x)", sx(f.Where))
	assert.Equal(t, "(. r a)", sx(f.RelProjection.Items[0].Expr))
	assert.Equal(t, "(. n b)", sx(f.NodeProjection.Items[0].Expr))
}

func TestParse_PathFunctions(t *testing.T) {
	q := mustParse(t, "MATCH p = shortestPath((a)-[*]-(b)), q = allShortestPaths((a)-[*]->(c)) RETURN p, q")
	parts := q.Head.Clauses[0].(*Match).Pattern
	assert.Equal(t, PathShortest, parts[0].Shortest)
	assert.Equal(t, DirectionBoth, parts[0].Element.Rels[0].Direction)
	assert.Equal(t, PathAllShortestPaths, parts[1].Shortest)
}

func TestParse_Positions(t *testing.T) {
	q := mustParse(t, "MATCH (n:Asset)\nWHERE n.score > 1\nRETURN n")
	m := q.Head.Clauses[0].(*Match)
	assert.Equal(t, Pos{Offset: 0, Line: 1, Col: 1}, m.Pos)
	assert.Equal(t, Pos{Offset: 6, Line: 1, Col: 7}, m.Pattern[0].Element.Nodes[0].Pos)
	cmp := m.Where.(*Binary)
	assert.Equal(t, Pos{Offset: 22, Line: 2, Col: 7}, cmp.Pos)
	assert.Equal(t, Pos{Offset: 34, Line: 3, Col: 1}, q.Head.Clauses[1].Position())
}

func TestParse_Errors(t *testing.T) {
	tests := []struct {
		q, code string
		line    int
		col     int
	}{
		{"", CodeUnexpectedEnd, 1, 1},
		{"   \n\t ", CodeUnexpectedEnd, 2, 3},
		{"// just a comment", CodeUnexpectedEnd, 1, 18},
		{"MATCH (n)", CodeSyntax, 1, 10},
		{"MATCH (n) WITH n", CodeSyntax, 1, 17},
		{"MATCH (n) RETURN n MATCH (m) RETURN m", CodeSyntax, 1, 20},
		{"MATCH (n) RETURN n n", CodeUnexpectedToken, 1, 20},
		{"MATCH (n RETURN n", CodeUnexpectedToken, 1, 10},
		{"MATCH (n)-[r->(m) RETURN n", CodeUnexpectedToken, 1, 13},
		{"MATCH (n)->(m) RETURN n", CodeUnexpectedToken, 1, 11},
		{"MATCH (n)<-[r]->(m) RETURN n", CodeUnsupported, 1, 16},
		{"MATCH (n:Group) RETURN n", CodeReservedWord, 1, 10},
		{"MATCH (n) RETURN n.order", CodeReservedWord, 1, 20},
		{"MATCH (end) RETURN 1", CodeReservedWord, 1, 8},
		{"MATCH (n) WHERE n.a != 1 RETURN n", CodeUnexpectedToken, 1, 21},
		{"MATCH (n) WHERE 1 < 2 < 3 RETURN n", CodeSyntax, 1, 23},
		{"MATCH (n) WHERE n:A:B RETURN n", CodeUnsupported, 1, 20},
		{"MATCH (n) RETURN n.x[]", CodeUnexpectedToken, 1, 22},
		{"RETURN n.l[0].x", CodeUnsupported, 1, 14},
		{"RETURN 170141183460469231731687303715884105728", CodeInvalidNumber, 1, 8},
		{"MATCH (a)-[*99999999999999999999]->(b) RETURN b", CodeInvalidNumber, 1, 13},
		{"RETURN CASE END", CodeUnexpectedToken, 1, 13},
		{"RETURN ``", CodeSyntax, 1, 8},
		{"RETURN ALL(x IN l)", CodeUnexpectedToken, 1, 18},
		{"MATCH (n) RETURN n UNION", CodeUnexpectedEnd, 1, 25},
		{"OPTIONAL (n) RETURN n", CodeUnexpectedToken, 1, 10},
		{"(n) RETURN n", CodeUnexpectedToken, 1, 1},
		{"MATCH p = foo((a)-->(b)) RETURN p", CodeUnexpectedToken, 1, 11},
	}
	for _, tt := range tests {
		t.Run(tt.q, func(t *testing.T) {
			_, err := Parse(tt.q)
			require.Error(t, err)
			var e *Error
			require.ErrorAs(t, err, &e)
			assert.Equal(t, tt.code, e.Code, e.Error())
			assert.Equal(t, tt.line, e.Pos.Line, e.Error())
			assert.Equal(t, tt.col, e.Pos.Col, e.Error())
			assert.NotEmpty(t, e.Message)
		})
	}
}

func TestParse_ErrorMessagesNameWhatWasExpected(t *testing.T) {
	_, err := Parse("MATCH (n RETURN n")
	assert.EqualError(t, err, "line 1, column 10: expected ')' to close the node pattern, found 'RETURN'")
	_, err = Parse("MATCH (n:Group) RETURN n")
	assert.EqualError(t, err, "line 1, column 10: GROUP is a reserved word and cannot be a bare label (backtick-quote it: `Group`)")
	_, err = Parse("MATCH (n) RETURN")
	assert.EqualError(t, err, "line 1, column 17: expected an expression, but the query ended")
}

func TestParse_DeepNestingIsRefused(t *testing.T) {
	deep := "RETURN "
	for i := 0; i < 500; i++ {
		deep += "("
	}
	deep += "1"
	for i := 0; i < 500; i++ {
		deep += ")"
	}
	_, err := Parse(deep)
	var e *Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, CodeTooComplex, e.Code)
}
