package graphnative

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/graphmem"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// testCatalog is the registry's tables in registry order, plus a virtual
// _Meta node table holding one row and an empty virtual rel table.
func testCatalog(t testing.TB) *Catalog {
	t.Helper()
	var defs []TableDef
	cols := func(props []graphschema.Prop) []Column {
		out := make([]Column, len(props))
		for i, p := range props {
			out[i] = Column{Name: p.Name, Type: p.Type.DDLType()}
		}
		return out
	}
	for _, l := range graphschema.NodeLabels {
		defs = append(defs, TableDef{Name: l.Name, Columns: cols(l.Props)})
	}
	defs = append(defs, TableDef{Name: "_Meta", Columns: []Column{{"id", "STRING"}, {"version", "STRING"}}})
	for _, r := range graphschema.Rels {
		defs = append(defs, TableDef{Name: r.Name, Rel: true, From: r.From, To: r.To, Columns: cols(r.Props)})
	}
	defs = append(defs, TableDef{Name: "Unloaded", Rel: true, From: "Asset", To: "Asset", Columns: []Column{{"via", "STRING"}}})
	cat, err := NewCatalog(defs, []MetaNode{{Table: "_Meta", Values: map[string]string{"id": "meta", "version": "v1"}}})
	require.NoError(t, err)
	return cat
}

// assetRow is an Asset node row in registry column order.
func assetRow(id, name, typ string, score int32) []graphmem.Value {
	l, _ := graphmem.LabelByName(graphschema.NodeAsset)
	vals := make([]graphmem.Value, len(l.Props()))
	vals[0] = graphmem.Str(id)
	for i, p := range l.Props() {
		switch p.Name {
		case "name":
			if name != "" {
				vals[i] = graphmem.Str(name)
			}
		case "type":
			vals[i] = graphmem.Str(typ)
		case "score":
			vals[i] = graphmem.Int(score)
		case "exposed":
			vals[i] = graphmem.Int(score / 50)
		}
	}
	return vals
}

func roleRow(id string, score int32) []graphmem.Value {
	l, _ := graphmem.LabelByName(graphschema.NodeIamRole)
	vals := make([]graphmem.Value, len(l.Props()))
	vals[0] = graphmem.Str(id)
	for i, p := range l.Props() {
		if p.Name == "score" {
			vals[i] = graphmem.Int(score)
		}
	}
	return vals
}

func relProps(t testing.TB, rel string, via string) []graphmem.Value {
	r, ok := graphmem.RelByName(rel)
	require.True(t, ok, rel)
	vals := make([]graphmem.Value, len(r.Props()))
	for i, p := range r.Props() {
		if p.Name == "via" && via != "" {
			vals[i] = graphmem.Str(via)
		}
	}
	return vals
}

// testGraph: a -> b -> c over ConnectedViaSG, a parallel a -> b, a self-loop
// on c, and a HasRole from a to role r1, which CanAssume r2.
func testGraph(t testing.TB) *graphmem.Snapshot {
	t.Helper()
	b := graphmem.NewBuilder()
	require.NoError(t, b.AddNode("Asset", assetRow("a", "alpha", "ec2_instance", 60)))
	require.NoError(t, b.AddNode("Asset", assetRow("b", "", "security_group", 10)))
	require.NoError(t, b.AddNode("Asset", assetRow("c", "gamma", "security_group", 0)))
	require.NoError(t, b.AddNode("IamRole", roleRow("r1", 70)))
	require.NoError(t, b.AddNode("IamRole", roleRow("r2", 20)))
	for _, e := range [][3]string{{"a", "b", "x"}, {"a", "b", "y"}, {"b", "c", ""}, {"c", "c", "loop"}} {
		require.NoError(t, b.AddRel("ConnectedViaSG", e[0], e[1], relProps(t, "ConnectedViaSG", e[2])))
	}
	require.NoError(t, b.AddRel("HasRole", "a", "r1", relProps(t, "HasRole", "")))
	require.NoError(t, b.AddRel("CanAssume", "r1", "r2", relProps(t, "CanAssume", "")))
	snap, err := b.Build()
	require.NoError(t, err)
	return snap
}

type result struct {
	cols []string
	rows []string
	err  *Error
}

func run(t testing.TB, cat *Catalog, snap *graphmem.Snapshot, q string, params map[string]any) result {
	t.Helper()
	p, err := Compile(context.Background(), cat, q, Options{Params: params})
	if err != nil {
		var ne *Error
		require.True(t, errors.As(err, &ne), "%v", err)
		return result{err: ne}
	}
	rows, err := p.Run(context.Background(), snap, params, RunOptions{})
	if err != nil {
		var ne *Error
		require.True(t, errors.As(err, &ne), "%v", err)
		return result{err: ne}
	}
	out := result{cols: rows.Columns()}
	for rows.HasNext() {
		vals, err := rows.Next()
		require.NoError(t, err)
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = render(v)
		}
		out.rows = append(out.rows, strings.Join(parts, " | "))
	}
	return out
}

// render prints a value compactly: nodes and rels by id, scalars with type.
func render(v any) string {
	switch x := v.(type) {
	case explore.NodeValue:
		return fmt.Sprintf("(%s %v)", x.Label, x.Properties["id"])
	case explore.RelValue:
		return fmt.Sprintf("[%s %d.%d]", x.Label, x.ID.TableID, x.ID.Offset)
	case explore.PathValue:
		parts := []string{}
		for _, n := range x.Nodes {
			parts = append(parts, render(n))
		}
		for _, r := range x.Relationships {
			parts = append(parts, render(r))
		}
		return "path{" + strings.Join(parts, " ") + "}"
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = render(e)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case nil:
		return "NULL"
	case *big.Int:
		return "int128(" + x.String() + ")"
	}
	return fmt.Sprintf("%T(%v)", v, v)
}

func sorted(rows []string) []string {
	out := append([]string(nil), rows...)
	sort.Strings(out)
	return out
}

func TestExecutor(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	cases := []struct {
		name    string
		q       string
		params  map[string]any
		rows    []string
		ordered bool
		cols    []string
	}{
		{name: "label scan", q: "MATCH (n:Asset) RETURN n.id", rows: []string{"string(a)", "string(b)", "string(c)"}, cols: []string{"n.id"}},
		{name: "label any-of", q: "MATCH (n:Asset|IamRole) WHERE n.score > 50 RETURN n.id", rows: []string{"string(a)", "string(r1)"}},
		{name: "unlabelled finds virtual meta", q: "MATCH (n) WHERE n.id = 'meta' RETURN label(n), n.version", rows: []string{"string(_Meta) | string(v1)"}},
		{name: "id anchor inline", q: "MATCH (n {id: 'b'}) RETURN n", rows: []string{"(Asset b)"}},
		{name: "id anchor IN param", q: "MATCH (n:Asset) WHERE n.id IN $ids RETURN n.id", params: map[string]any{"ids": []any{"a", "c", "a", "zz"}}, rows: []string{"string(a)", "string(c)"}},
		{name: "expand out with parallel rels", q: "MATCH (a {id:'a'})-[r:ConnectedViaSG]->(b) RETURN b.id, r.via", rows: []string{"string(b) | string(x)", "string(b) | string(y)"}},
		{name: "expand in", q: "MATCH (b {id:'b'})<-[r]-(a) RETURN a.id", rows: []string{"string(a)", "string(a)"}},
		{name: "undirected self-loop twice", q: "MATCH (c {id:'c'})-[r:ConnectedViaSG]-(x) RETURN x.id", rows: []string{"string(b)", "string(c)", "string(c)"}},
		{name: "rel any-of", q: "MATCH (a:Asset {id:'a'})-[r:HasRole|ConnectedViaSG]->(x) RETURN label(r), x.id", rows: []string{"string(ConnectedViaSG) | string(b)", "string(ConnectedViaSG) | string(b)", "string(HasRole) | string(r1)"}},
		{name: "rel table endpoint mismatch is empty", q: "MATCH (a:IamRole)-[:ConnectedViaSG]->(x) RETURN x", rows: nil},
		{name: "virtual rel is empty", q: "MATCH ()-[r:Unloaded]->() RETURN count(r)", rows: []string{"int64(0)"}},
		{name: "no rel uniqueness", q: "MATCH (a {id:'a'})-[r1:ConnectedViaSG]->(b)<-[r2:ConnectedViaSG]-(c) RETURN count(*)", rows: []string{"int64(4)"}},
		{name: "var-length walk", q: "MATCH (a {id:'a'})-[r:ConnectedViaSG*2..3]->(x) RETURN x.id, length(r)", rows: []string{"string(c) | int64(2)", "string(c) | int64(2)", "string(c) | int64(3)", "string(c) | int64(3)"}},
		{name: "var-length zero hops", q: "MATCH (a {id:'a'})-[:HasRole*0..1]->(x) RETURN x.id", rows: []string{"string(a)", "string(r1)"}},
		{name: "var-length rel value holds the middle nodes", q: "MATCH (a {id:'a'})-[r:HasRole|CanAssume*2]->(x) RETURN r", rows: []string{"path{(IamRole r1) [HasRole 43.0] [CanAssume 53.0]}"}},
		{name: "shortest", q: "MATCH p = (a {id:'a'})-[* SHORTEST 1..5]->(x {id:'r2'}) RETURN length(p)", rows: []string{"int64(2)"}},
		{name: "all shortest", q: "MATCH p = (a {id:'a'})-[:ConnectedViaSG* ALL SHORTEST 1..5]->(x {id:'c'}) RETURN length(p)", rows: []string{"int64(2)", "int64(2)"}},
		{name: "optional null-extends", q: "MATCH (n:Asset {id:'b'}) OPTIONAL MATCH (n)-[:HasRole]->(r) RETURN n.id, r", rows: []string{"string(b) | NULL"}},
		{name: "where three-valued", q: "MATCH (n:Asset) WHERE n.name = 'alpha' OR n.name IS NULL RETURN n.id", rows: []string{"string(a)", "string(b)"}},
		{name: "not pattern", q: "MATCH (n:Asset) WHERE NOT (n)-[:ConnectedViaSG]->() RETURN n.id", rows: nil},
		{name: "pattern predicate", q: "MATCH (n:Asset) WHERE (n)-[:HasRole]->() RETURN n.id", rows: []string{"string(a)"}},
		{name: "count subquery", q: "MATCH (n:Asset) RETURN n.id, COUNT { MATCH (n)-[:ConnectedViaSG]->() } AS c", rows: []string{"string(a) | int64(2)", "string(b) | int64(1)", "string(c) | int64(1)"}},
		{name: "aggregates", q: "MATCH (n:Asset) RETURN count(*), count(n.name), sum(n.score), avg(n.score), min(n.score), max(n.name)", rows: []string{"int64(3) | int64(2) | int128(70) | float64(23.333333333333332) | int32(0) | string(gamma)"}},
		{name: "aggregate over nothing", q: "MATCH (n:Asset {id:'nope'}) RETURN count(*), collect(n.id), sum(n.score)", rows: []string{"int64(0) | [] | NULL"}},
		{name: "grouping", q: "MATCH (n:Asset) RETURN n.type, count(*) AS c", rows: []string{"string(ec2_instance) | int64(1)", "string(security_group) | int64(2)"}},
		{name: "with aggregate and where", q: "MATCH (n:Asset)-[:ConnectedViaSG]->(m) WITH n, count(m) AS c WHERE c > 1 RETURN n.id, c", rows: []string{"string(a) | int64(2)"}},
		{name: "count distinct", q: "MATCH (n:Asset)-[:ConnectedViaSG]->(m) RETURN count(DISTINCT m)", rows: []string{"int64(2)"}},
		{name: "order nulls last asc", q: "MATCH (n:Asset) RETURN n.name ORDER BY n.name", rows: []string{"string(alpha)", "string(gamma)", "NULL"}, ordered: true},
		{name: "order nulls first desc", q: "MATCH (n:Asset) RETURN n.name ORDER BY n.name DESC", rows: []string{"NULL", "string(gamma)", "string(alpha)"}, ordered: true},
		{name: "order by case, skip, limit", q: "MATCH (n:Asset) RETURN n.id ORDER BY CASE n.id WHEN 'b' THEN 0 ELSE 1 END, n.id SKIP 1 LIMIT 1", rows: []string{"string(a)"}, ordered: true},
		{name: "distinct", q: "MATCH (n:Asset) RETURN DISTINCT n.type", rows: []string{"string(ec2_instance)", "string(security_group)"}},
		{name: "unwind", q: "UNWIND [1, 2, 2] AS x RETURN x, count(*)", rows: []string{"int64(1) | int64(1)", "int64(2) | int64(2)"}},
		{name: "unwind collected nodes", q: "MATCH (n:Asset) WITH collect(n) AS ns UNWIND ns AS m RETURN m.name", rows: []string{"string(alpha)", "string(gamma)", "NULL"}},
		{name: "union", q: "MATCH (n:Asset) RETURN n.type AS t UNION MATCH (n:IamRole) RETURN n.id AS t", rows: []string{"string(ec2_instance)", "string(r1)", "string(r2)", "string(security_group)"}},
		{name: "literals", q: "RETURN 1, 1.5, 'a', true, null, [1, 2], 7/2, 2^3", rows: []string{"int64(1) | float64(1.5) | string(a) | bool(true) | NULL | [int64(1),int64(2)] | int64(3) | float64(8)"},
			cols: []string{"1", "1.500000", "a", "True", "", "LIST_CREATION(1,2)", "/(7,2)", "^(CAST(2, DOUBLE),CAST(3, DOUBLE))"}},
		{name: "int32 arithmetic", q: "MATCH (n {id:'a'}) RETURN n.score + n.score, n.score * 2, -n.score", rows: []string{"int32(120) | int64(120) | int32(-60)"}},
		{name: "string concat skips null", q: "MATCH (n {id:'b'}) RETURN n.id + n.name", rows: []string{"string(b)"}},
		{name: "in ignores null elements", q: "RETURN 2 IN [1, null], 1 IN [1, null], null IN [1]", rows: []string{"bool(false) | bool(true) | NULL"}},
		{name: "string predicates and functions", q: "MATCH (n {id:'a'}) RETURN n.name STARTS WITH 'al', n.name CONTAINS 'ph', upper(n.name), size(n.name), coalesce(null, n.id)", rows: []string{"bool(true) | bool(true) | string(ALPHA) | int64(5) | string(a)"}},
		{name: "column names", q: "MATCH (n:Asset {id:'a'}) RETURN n.score > 1, count(n), id(n)", cols: []string{"GREATER_THAN(CAST(n.score, INT64),1)", "COUNT(n._ID)", "n._ID"}, rows: []string{"bool(true) | int64(1) | explore.ElementID({0 0})"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := run(t, cat, snap, c.q, c.params)
			require.Nil(t, got.err, "%v", got.err)
			if c.cols != nil {
				assert.Equal(t, c.cols, got.cols)
			}
			if c.ordered {
				assert.Equal(t, c.rows, got.rows)
				return
			}
			assert.Equal(t, sorted(c.rows), sorted(got.rows))
		})
	}
}

func TestExecutorErrorClasses(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	cases := []struct {
		q      string
		class  Class
		prefix string
	}{
		{"MATCH (n:Asset RETURN n", ClassRejected, "Parser exception:"},
		{"MATCH (n:Nope) RETURN n", ClassRejected, "Binder exception: Table Nope does not exist."},
		{"MATCH (n:Asset) RETURN m", ClassRejected, "Binder exception: Variable m is not in scope."},
		{"MATCH (n:Asset) RETURN n.nosuch", ClassRejected, "Binder exception: Cannot find property nosuch for n."},
		{"MATCH (n:Asset) RETURN foo(n)", ClassRejected, "Catalog exception: function FOO does not exist."},
		{"MATCH (n:Asset) WHERE n.exposed = true RETURN n", ClassRejected, "Binder exception: Type Mismatch"},
		{"MATCH (n:Asset) RETURN n.score > 1 AND n.name", ClassRejected, "Binder exception: Expression n.name has data type STRING but expected BOOL"},
		{"MATCH (n) DETACH DELETE n", ClassReadOnly, readOnlyMessage},
		{"CREATE (n:Asset {id: 'x'})", ClassReadOnly, readOnlyMessage},
		{"MATCH (n:Asset) WHERE n.name = 1 RETURN n", ClassRuntime, "Conversion exception:"},
		{"RETURN 1 / 0", ClassRuntime, "Runtime exception: Divide by zero."},
	}
	for _, c := range cases {
		got := run(t, cat, snap, c.q, nil)
		require.NotNil(t, got.err, c.q)
		assert.Equal(t, c.class, got.err.Class, c.q)
		assert.True(t, strings.HasPrefix(got.err.Message, c.prefix), "%s: %s", c.q, got.err.Message)
	}
}

func TestExecutorPathDepthCap(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	_, err := Compile(context.Background(), cat, "MATCH (a)-[*1..7]->(b) RETURN b", Options{MaxPathDepth: 6})
	var ne *Error
	require.ErrorAs(t, err, &ne)
	assert.Equal(t, ClassRejected, ne.Class)
	assert.Equal(t, "Binder exception: Upper bound of rel  exceeds maximum: 6.", ne.Message)

	// An unbounded * stops at the cap.
	p, err := Compile(context.Background(), cat, "MATCH (a {id:'c'})-[r:ConnectedViaSG*]->(b) RETURN length(r)", Options{MaxPathDepth: 3})
	require.NoError(t, err)
	rows, err := p.Run(context.Background(), snap, nil, RunOptions{})
	require.NoError(t, err)
	assert.Equal(t, 3, rows.Len(), "the self-loop walks once per length up to the cap")
}

func TestExecutorInterrupt(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	p, err := Compile(context.Background(), cat, "MATCH (n) RETURN n", Options{})
	require.NoError(t, err)
	_, err = p.Run(context.Background(), snap, nil, RunOptions{Deadline: time.Now().Add(-time.Second)})
	var ne *Error
	require.ErrorAs(t, err, &ne)
	assert.Equal(t, ClassInterrupted, ne.Class)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = p.Run(ctx, snap, nil, RunOptions{})
	require.ErrorAs(t, err, &ne)
	assert.Equal(t, ClassInterrupted, ne.Class)
}

func TestExecutorResultCaps(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	p, err := Compile(context.Background(), cat, "MATCH (n) RETURN n, n.id", Options{})
	require.NoError(t, err)
	_, err = p.Run(context.Background(), snap, nil, RunOptions{MaxCells: 3})
	var ne *Error
	require.ErrorAs(t, err, &ne)
	assert.Equal(t, ClassResourceLimit, ne.Class)
	assert.Equal(t, bufferFullMessage, ne.Message)

	rows, err := p.Run(context.Background(), snap, nil, RunOptions{})
	require.NoError(t, err)
	rows.SetBudget(&Budget{Bytes: 4 << 20, Values: 65536, MaxCellBytes: 64 << 10, MaxCollectionItems: 4, MaxDepth: 16})
	_, err = rows.Next()
	require.ErrorIs(t, err, ErrResultLimit, "a node with more properties than MaxCollectionItems is over budget")
}

// TestNodeValueShape pins the union property map and element ids: an
// unlabelled variable carries every table's columns, NULL where its own
// table has none.
func TestNodeValueShape(t *testing.T) {
	cat, snap := testCatalog(t), testGraph(t)
	p, err := Compile(context.Background(), cat, "MATCH (n {id: 'r1'}) RETURN n", Options{})
	require.NoError(t, err)
	rows, err := p.Run(context.Background(), snap, nil, RunOptions{})
	require.NoError(t, err)
	vals, err := rows.Next()
	require.NoError(t, err)
	n := vals[0].(explore.NodeValue)
	role := cat.nodes[cat.nodeByIx["IamRole"]]
	assert.Equal(t, explore.ElementID{TableID: role.tableID, Offset: 0}, n.ID)
	assert.Equal(t, "IamRole", n.Label)
	assert.Equal(t, int32(70), n.Properties["score"])
	assert.Contains(t, n.Properties, "version", "the virtual table's column is in the union")
	assert.Nil(t, n.Properties["ecosystem"])
}
