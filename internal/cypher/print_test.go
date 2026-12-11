package cypher

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stripSpelling zeroes what the AST records about spelling rather than
// meaning — positions and projection-item source text — so two ASTs can be
// compared for meaning.
func stripSpelling(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			stripSpelling(v.Elem())
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			stripSpelling(v.Index(i))
		}
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(Pos{}) {
			v.Set(reflect.Zero(v.Type()))
			return
		}
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			name := v.Type().Field(i).Name
			if (v.Type() == reflect.TypeOf(ProjectionItem{}) && name == "Text") ||
				(v.Type() == reflect.TypeOf(Lambda{}) && name == "Text") ||
				(v.Type() == reflect.TypeOf(Quantifier{}) && name == "WhereText") {
				f.SetString("")
				continue
			}
			stripSpelling(f)
		}
	}
}

// assertRoundTrip checks parse → print → parse yields an equal AST, and that
// printing is a fixed point.
func assertRoundTrip(t *testing.T, q string) {
	t.Helper()
	first, err := Parse(q)
	require.NoError(t, err, q)
	printed := first.String()
	second, err := Parse(printed)
	require.NoError(t, err, "printed form does not parse:\n%s\nfrom:\n%s", printed, q)
	assert.Equal(t, printed, second.String(), "printing is not a fixed point")
	stripSpelling(reflect.ValueOf(first))
	stripSpelling(reflect.ValueOf(second))
	assert.Equal(t, first, second, "round trip changed the AST:\n%s\nprinted:\n%s", q, printed)
}

func TestRoundTrip_GrammarCoverage(t *testing.T) {
	for _, q := range grammarCoverage {
		t.Run(q, func(t *testing.T) { assertRoundTrip(t, q) })
	}
}

// These are the shapes where a careless printer would change the meaning:
// each is parenthesized or quoted so that re-parsing gives the same tree.
func TestRoundTrip_AmbiguousShapes(t *testing.T) {
	for _, q := range []string{
		"RETURN (a + b) * c, a - (b - c), (a OR b) AND c, NOT (a AND b), (a = b) = c",
		"RETURN (a + b) IN c, a IN (b + c), (-a)[0], -(a[0]), (-a).x, (-1).x, -(1), -(-1), +(1), a - (-b)",
		"RETURN (a IS NULL).x, (a IN b).c, (n:A).x, (n:A):B, (x!)!, (a ^ b) ^ c, a ^ (b ^ c)",
		"RETURN x[(n:A)], x[(n:A)..(m:B)], [(a | b)], [x IN l WHERE (a | b) | x]",
		"MATCH (n) WHERE [x IN l WHERE (x:A|B) | x] RETURN n",
		"RETURN [(a | (b)-->(c))], [p = (a)-->(b)], [(a)-->(b) | (x | y)]",
		"RETURN `count`, `match`, `Group`, `a``b`, `1x`, `x y`, `set`, {`end`: 1, '': 2}",
		"MATCH (`end`:`Group` {`order`: 1})-[`r`:`ON`]->() RETURN `end`.`order`",
		"RETURN `cast`(1), `cast`(1, 2, 3), cast(1, 'INT64'), `exists`(x), `any`(y)",
		"RETURN $`a b`, $`12`, $0, 'a\\nb\\t\\\\\\'\"', '\x01\x7f', 1e300, 1e-300, 0.1, 100.0, -0.0",
		"RETURN list_transform(l, x -> x | 1), f((a) - (b)), f(k := (a | b))",
		"MATCH (a)-[e* SHORTEST 2 (r, n | WHERE (r.x | 1) > 0)]->(b) RETURN e",
		"MATCH (a) WHERE (a)-[:R]->() OR NOT (a)<-[:S]-() RETURN COUNT { MATCH (a)-->() WHERE a.x } > 1",
	} {
		t.Run(q, func(t *testing.T) { assertRoundTrip(t, q) })
	}
}

func TestString_Canonical(t *testing.T) {
	tests := []struct{ in, want string }{
		{"match (n:Asset) where n.score>=61 return n order by n.score desc limit 50",
			"MATCH (n:Asset) WHERE n.score >= 61\nRETURN n ORDER BY n.score DESC LIMIT 50"},
		{"MATCH (n:A:B)-[:R|:S*1..1]-(m) RETURN n", "MATCH (n:A|B)-[:R|S*1]-(m)\nRETURN n"},
		{"MATCH (g:`Group`) RETURN g.type AS type, count(*) AS count", "MATCH (g:`Group`)\nRETURN g.type AS type, count(*) AS count"},
		{"RETURN 1e5, 'it''s'", ""},
		{"MATCH (a)-[* shortest 1..3]->(b) RETURN a UNION all RETURN 1", "MATCH (a)-[* SHORTEST 1..3]->(b)\nRETURN a\nUNION ALL\nRETURN 1"},
		{"RETURN [x IN l]", "RETURN [x IN l]"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			q, err := Parse(tt.in)
			if tt.want == "" {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, q.String())
		})
	}
}
