package graphnative

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

func TestSetSemanticsAfter(t *testing.T) {
	for _, c := range []struct {
		q    string
		want bool
	}{
		{"MATCH (a)-[*1..3]->(b) RETURN DISTINCT b.id", true},
		{"MATCH (a)-[*1..3]->(b) RETURN collect(DISTINCT b.id)", true},
		{"MATCH (a)-[*1..3]->(b) RETURN a.id, min(b.id), max(b.id), count(DISTINCT b)", true},
		{"MATCH (a)-[*1..3]->(b) WITH DISTINCT b RETURN count(*)", true},
		{"MATCH (a)-[*1..3]->(b) RETURN b.id", false},
		{"MATCH (a)-[*1..3]->(b) RETURN count(*)", false},
		{"MATCH (a)-[*1..3]->(b) RETURN collect(b.id)", false},
		{"MATCH (a)-[*1..3]->(b) RETURN DISTINCT * ", true},
		{"MATCH (a)-[*1..3]->(b) RETURN *, min(b.id)", false},
		{"MATCH (a)-[*1..3]->(b) MATCH (b)-[]->(c) RETURN DISTINCT c.id", true},
		// DISTINCT applies after aggregation: an aggregate that counts rows
		// still needs every one.
		{"MATCH (a)-[*1..3]->(b) RETURN DISTINCT b.id, count(*)", false},
		{"MATCH (a)-[*1..3]->(b) WITH DISTINCT b.id AS b, count(*) AS n RETURN b, n", false},
		{"MATCH (a)-[*1..3]->(b) RETURN DISTINCT sum(1)", false},
		{"MATCH (a)-[*1..3]->(b) RETURN DISTINCT b.id, collect(a.id)", false},
		{"MATCH (a)-[*1..3]->(b) RETURN DISTINCT b.id, count(*) + 1", false},
		{"MATCH (a)-[*1..3]->(b) RETURN DISTINCT b.id, min(a.id), max(a.id)", true},
		{"MATCH (a)-[*1..3]->(b) RETURN DISTINCT b.id, count(DISTINCT a)", true},
		{"MATCH (a)-[*1..3]->(b) RETURN DISTINCT *, min(b.id)", true},
	} {
		q, err := cypher.Parse(c.q)
		require.NoError(t, err, c.q)
		assert.Equal(t, c.want, setSemanticsAfter(q.Head.Clauses, 0), c.q)
	}
}

func TestCountRefs(t *testing.T) {
	q, err := cypher.Parse("MATCH (a)-[r*1..3]->(b)-[s]->(c) WHERE EXISTS { MATCH (c)-[]->(d) } RETURN a.id, s")
	require.NoError(t, err)
	refs := countRefs(q.Head)
	assert.Equal(t, 2, refs["a"])
	assert.Equal(t, 1, refs["r"])
	assert.Equal(t, 1, refs["b"], "a junction is written once; step.leaf keeps it bound")
	assert.Equal(t, 2, refs["s"])
	assert.Equal(t, 2, refs["c"], "an EXISTS pattern reads c")
	assert.Equal(t, 1, refs["d"])

	// A variable read only inside a lambda, a named argument or a label
	// check is read.
	for _, q := range []string{
		"MATCH (a)-[r*1..2]->(c) RETURN DISTINCT list_transform([1], x -> size(rels(r)))",
		"MATCH (a)-[r*1..2]->(c) RETURN DISTINCT list_filter([1], x -> r IS NOT NULL)",
		"MATCH (a)-[r*1..2]->(c) WHERE r:ConnectedViaSG RETURN DISTINCT c.id",
	} {
		parsed, err := cypher.Parse(q)
		require.NoError(t, err, q)
		assert.Equal(t, 2, countRefs(parsed.Head)["r"], q)
	}
}

// walkExpr reaches every sub-expression of every expression type: a type it
// skips hides the variables under it from countRefs, which then treats them
// as unread. Each type, built with a distinct variable in every expression
// field (through slices, pointers and patterns), must yield all of them.
func TestWalkExprVisitsEverySubexpression(t *testing.T) {
	samples := []cypher.Expr{
		&cypher.NullLit{}, &cypher.BoolLit{}, &cypher.IntLit{}, &cypher.FloatLit{}, &cypher.StringLit{},
		&cypher.Parameter{}, &cypher.Variable{}, &cypher.PropertyAccess{}, &cypher.ListLit{}, &cypher.MapLit{},
		&cypher.Unary{}, &cypher.Binary{}, &cypher.IsNull{}, &cypher.Index{}, &cypher.Slice{},
		&cypher.LabelCheck{}, &cypher.FunctionCall{}, &cypher.Lambda{}, &cypher.NamedArg{}, &cypher.Cast{},
		&cypher.Case{}, &cypher.Quantifier{}, &cypher.ListComprehension{}, &cypher.PatternExpr{},
		&cypher.PatternComprehension{}, &cypher.Subquery{},
	}
	var names []string
	for _, e := range samples {
		names = append(names, reflect.TypeOf(e).Elem().Name())
	}
	assert.ElementsMatch(t, exprNodeTypes(t), names, "a new cypher.Expr type needs a sample here and a case in walkExpr")

	exprType := reflect.TypeFor[cypher.Expr]()
	for _, e := range samples {
		var want []string
		var fill func(v reflect.Value, depth int)
		fill = func(v reflect.Value, depth int) {
			switch {
			case v.Type() == exprType:
				name := fmt.Sprintf("v%d", len(want))
				want = append(want, name)
				v.Set(reflect.ValueOf(&cypher.Variable{Name: name}))
			case v.Kind() == reflect.Pointer && v.Type().Elem().Kind() == reflect.Struct && depth < 8:
				p := reflect.New(v.Type().Elem())
				fill(p.Elem(), depth+1)
				v.Set(p)
			case v.Kind() == reflect.Slice:
				s := reflect.MakeSlice(v.Type(), 1, 1)
				fill(s.Index(0), depth)
				v.Set(s)
			case v.Kind() == reflect.Struct:
				for i := range v.NumField() {
					if v.Field(i).CanSet() {
						fill(v.Field(i), depth)
					}
				}
			}
		}
		fill(reflect.ValueOf(e).Elem(), 0)
		var got []string
		walkExpr(e, func(x cypher.Expr) bool {
			if v, ok := x.(*cypher.Variable); ok && v != e {
				got = append(got, v.Name)
			}
			return true
		})
		assert.ElementsMatch(t, want, got, "%T", e)
	}
}

// exprNodeTypes names every type with an exprNode method in internal/cypher.
func exprNodeTypes(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("../cypher/*.go")
	require.NoError(t, err)
	var names []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		require.NoError(t, err)
		for _, d := range file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Name.Name != "exprNode" || fd.Recv == nil {
				continue
			}
			if star, ok := fd.Recv.List[0].Type.(*ast.StarExpr); ok {
				names = append(names, star.X.(*ast.Ident).Name)
			}
		}
	}
	require.NotEmpty(t, names)
	return names
}

func TestPercentileOf(t *testing.T) {
	vals := []any{int64(4), int64(1), int64(3), int64(2)}
	for _, c := range []struct {
		p    float64
		cont bool
		want any
	}{
		{0.5, true, 2.5}, {0.25, true, 1.75}, {0, true, 1.0}, {1, true, 4.0},
		{0.5, false, int64(2)}, {0.25, false, int64(1)}, {0, false, int64(1)}, {1, false, int64(4)},
	} {
		assert.Equal(t, c.want, percentileOf(nil, vals, c.p, c.cont), "%v %v", c.p, c.cont)
	}
	assert.Nil(t, percentileOf(nil, nil, 0.5, true))
}

// A start node reached from many rows has its endpoint set swept once and
// reused; the answers are those of the unmemoised sweep, which a recursive
// filter forces.
func TestReachEndsMemoMatchesTheSweep(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	for _, c := range []struct{ memo, swept string }{
		{
			"UNWIND range(1, 5) AS i MATCH (a:Asset {id: 'a'})-[:ConnectedViaSG*1..3]->(b) RETURN DISTINCT i, b.id ORDER BY i, b.id",
			"UNWIND range(1, 5) AS i MATCH (a:Asset {id: 'a'})-[:ConnectedViaSG*1..3 (r, n | WHERE n.id <> '')]->(b) RETURN DISTINCT i, b.id ORDER BY i, b.id",
		},
		{
			"MATCH (x:Asset), (a:Asset)-[:ConnectedViaSG*1..2]->(b) WITH x.id AS x, min(b.id) AS m, max(b.id) AS n RETURN x, m, n ORDER BY x",
			"MATCH (x:Asset), (a:Asset)-[:ConnectedViaSG*1..2 (r, n | WHERE n.id <> '')]->(b) WITH x.id AS x, min(b.id) AS m, max(b.id) AS n RETURN x, m, n ORDER BY x",
		},
		{
			"MATCH (x:Asset) WHERE EXISTS { MATCH (y:Asset)-[:ConnectedViaSG*1..3]->(:Asset {id: 'c'}) } RETURN x.id ORDER BY x.id",
			"MATCH (x:Asset) WHERE EXISTS { MATCH (y:Asset)-[:ConnectedViaSG*1..3 (r, n | WHERE n.id <> '')]->(:Asset {id: 'c'}) } RETURN x.id ORDER BY x.id",
		},
	} {
		got, want := run(t, cat, snap, c.memo, nil), run(t, cat, snap, c.swept, nil)
		require.Nil(t, got.err, c.memo)
		require.Nil(t, want.err, c.swept)
		require.NotEmpty(t, want.rows, c.swept)
		assert.Equal(t, want.rows, got.rows, c.memo)
	}
}
