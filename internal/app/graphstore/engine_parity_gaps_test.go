package graphstore

import (
	"fmt"
	"strings"
	"testing"
)

// gapQueries pin the dialect gaps closed after the first parity pass, each
// measured on Ladybug first: n.*, join hints, recursive rel filters,
// weighted and openCypher shortest paths, SHORTEST bounds, quantifier and
// comprehension forms, parameters and implicit casts.
var gapQueries = []string{
	// n.* expands to one column per property; its alias is ignored.
	"MATCH (n:Asset {id:'lb-1'}) RETURN n.*",
	"MATCH (n:IamRole) RETURN n.* AS x",
	"MATCH (n {id:'lb-1'}) RETURN n.id, n.*",
	"MATCH (n:Asset:IamRole {id:'lb-1'}) RETURN DISTINCT n.*",
	"MATCH (n:Asset {id:'lb-1'}) RETURN n.*, count(*)",
	"MATCH (n:Asset {id:'lb-1'})-[r]->(m) RETURN r.*",
	"MATCH (n:Asset {id:'lb-1'})-[r:HasRole|ContainsData]->(m) RETURN r.*",
	"MATCH (n:Asset {id:'lb-1'}) OPTIONAL MATCH (n)-[:CanAssume]->(z) RETURN z.*",
	"MATCH (n:Asset) UNWIND [n] AS m RETURN m.*",
	"UNWIND [{a: 1, b: 'x'}] AS s RETURN s.*",
	"MATCH (n:Asset {id:'lb-1'}) RETURN n.* UNION MATCH (n:Asset {id:'lb-1'}) RETURN n.*",
	"MATCH (n:Asset {id:'lb-1'}) RETURN size(n.*)",
	"MATCH (n:Asset {id:'lb-1'}) WITH n.* RETURN *",
	"MATCH p = (n:Asset {id:'lb-1'})-[r:HasRole]->(m) RETURN p.*",
	"MATCH (n:Asset {id:'lb-1'})-[r*1..2]->(m) RETURN r.*",
	"MATCH (n:Asset) WITH n.id AS x RETURN x.*",
	// Join hints order Ladybug's joins; the native engine checks them.
	"MATCH (a:Asset)-[r:HasRole]->(b:IamRole) HINT (a JOIN r) JOIN b RETURN a.id, b.id",
	"MATCH (a:Asset)-[r:HasRole]->(b:IamRole) HINT a JOIN (r JOIN b) RETURN a.id, b.id",
	"MATCH (a:Asset)-[r:HasRole]->(b:IamRole) HINT b JOIN (r JOIN a) RETURN a.id, b.id",
	"MATCH (a:Asset)-[r:HasRole]->(b:IamRole) HINT (a JOIN r) JOIN (b JOIN r) RETURN a.id",
	"MATCH (a:Asset)-[r:HasRole]->(b:IamRole)-[r2:CanAssume]->(c) HINT ((a JOIN r) JOIN b) JOIN (r2 JOIN c) RETURN c.id",
	"MATCH (a:Asset) MATCH (a)-[r:HasRole]->(b:IamRole) HINT a JOIN (r JOIN b) RETURN b.id",
	"MATCH (a:Asset) OPTIONAL MATCH (a)-[r:HasRole]->(b:IamRole) HINT a JOIN (r JOIN b) RETURN a.id, b.id",
	"MATCH (a:Asset)-[r:HasRole*1..2]->(b:IamRole) HINT a JOIN (r JOIN b) RETURN a.id",
	"MATCH (a:Asset) HINT a RETURN a.id",
	"MATCH (a:Asset) WHERE EXISTS { MATCH (a)-[r:HasRole]->(b) HINT a JOIN (r JOIN b) } RETURN a.id",
	"MATCH (a:Asset)-[r:HasRole]->(b:IamRole) HINT (a JOIN r) RETURN a.id",
	"MATCH (a:Asset)-[r:HasRole]->(b:IamRole) HINT (a JOIN b) JOIN r RETURN a.id",
	"MATCH (a:Asset)-[r:HasRole]->(b:IamRole) HINT a JOIN a JOIN r JOIN b RETURN a.id",
	"MATCH (a:Asset)-[r:HasRole]->(b:IamRole) HINT (a JOIN r) JOIN zz RETURN a.id",
	"MATCH (a:Asset)-[:HasRole]->(b:IamRole) HINT a JOIN b RETURN a.id",
	"MATCH (a:Asset), (b:IamRole) HINT a JOIN b RETURN a.id",
	"MATCH p = (a:Asset)-[r:HasRole]->(b:IamRole) HINT a JOIN (r JOIN p) RETURN a.id",
	"MATCH (a:Asset)-[r:HasRole]->(b:IamRole)-[r2:CanAssume]->(c) HINT ((a JOIN r) JOIN c) JOIN (r2 JOIN b) RETURN c.id",
	"MATCH (a:Asset)-[r:HasRole]->(b:IamRole) HINT b MULTI_JOIN r MULTI_JOIN a RETURN a.id",
	"MATCH (a:Asset)-[r:HasRole]->(b:IamRole)<-[r2:HasRole]-(c:Asset) HINT b MULTI_JOIN r MULTI_JOIN r2 RETURN a.id",
	"MATCH (a:Asset)-[r:HasRole]->(b:IamRole)<-[r2:HasRole]-(c:Asset) HINT ((b MULTI_JOIN r MULTI_JOIN r2) JOIN a) JOIN c RETURN a.id, c.id",
	// Recursive rel filters: node predicates hold between the ends of a
	// walk, and at the far end of a shortest path too.
	"MATCH p = (a {id:'repo-1'})-[r*1..3 (e, n | WHERE n.provider = 'aws')]->(b) RETURN b.id, length(p)",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE label(e) <> 'DeploysTo')]->(b) RETURN b.id, length(r)",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE n.id <> 'pod-1' AND e.via IS NULL)]->(b) RETURN b.id, r",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | {e.trust_type}, {n.name})]->(b) RETURN b.id, r",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE n.provider = 'aws' | {}, {n.name})]->(b) RETURN b.id, r",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | {e.trust_type, e.subject}, {n.name, n.score})]->(b) RETURN r",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | {e.trust_type AS t}, {n.name})]->(b) RETURN r",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | {}, {})]->(b) RETURN r",
	// A path through a projecting filter: Ladybug sometimes pads the
	// projected nodes with the path's other keys as NULL, row by row; the
	// native engine renders the projection alone. Values agree.
	"MATCH p = (a {id:'repo-1'})-[r*1..3 (e, n | WHERE n.provider = 'aws' | {e.trust_type}, {n.name})]->(b) RETURN length(p), properties(nodes(p), 'name')",
	"MATCH (a {id:'repo-1'})-[r* SHORTEST 1..3 (e, n | WHERE n.provider = 'aws')]->(b) RETURN b.id, length(r)",
	"MATCH (a {id:'lb-1'})-[r* ALL SHORTEST 1..3 (e, n | WHERE n.id <> 'role-1')]->(b) RETURN b.id, length(r)",
	"MATCH (a {id:'repo-1'})-[r* ALL SHORTEST 1..3 (e, n | WHERE n.provider = 'aws')]->(b) RETURN b.id, length(r)",
	"MATCH (a {id:'repo-1'})-[r* TRAIL 1..3 (e, n | WHERE n.provider = 'aws')]->(b) RETURN b.id, length(r)",
	"MATCH (a {id:'repo-1'})-[r*0..3 (e, n | WHERE n.provider = 'aws')]->(b) RETURN b.id, length(r)",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE n.provider = 'aws')]-(b) RETURN b.id, length(r)",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE NOT (n)-[:CanAssume]->())]->(b) RETURN b.id, length(r)",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE n.score > 10)]->(b) RETURN b.id, length(r)",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE n.provider = 'aws' OR n.provider = 'gcp')]->(b) RETURN b.id, length(r)",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE e.trust_type = 'oidc' OR e.trust_type IS NULL)]->(b) RETURN b.id, length(r)",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE NOT e.trust_type = 'oidc')]->(b) RETURN b.id, length(r)",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE 1 = 1)]->(b) RETURN b.id",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE false)]->(b) RETURN b.id",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n)]->(b) RETURN b.id",
	"MATCH (a {id:'repo-1'})-[r*1..3 (a, n | WHERE n.provider = 'aws')]->(b) RETURN b.id",
	"MATCH (a {id:'repo-1'})-[r:FederatedAccess|DeploysTo*1..3 (e, n | WHERE label(n) = 'IamRole')]->(b) RETURN b.id, length(r)",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE a.id = 'x')]->(b) RETURN b.id",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE n.nosuch = 1)]->(b) RETURN b.id",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | {e.nosuch}, {n.name})]->(b) RETURN r",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | {upper(e.trust_type)}, {n.name})]->(b) RETURN r",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | {*}, {n.name})]->(b) RETURN r",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE e.trust_type = 'oidc' OR n.id IS NULL)]->(b) RETURN b.id",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE 1)]->(b) RETURN b.id",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE count(*) > 1)]->(b) RETURN b.id",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE e.trust_type = $x)]->(b) RETURN b.id",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE e.trust_type = 'oidc')]->(b) RETURN e",
	// Weighted shortest paths: every rel property is a STRING.
	"MATCH p = (a {id:'lb-1'})-[r* WSHORTEST(via) 1..4]->(b {id:'role-2'}) RETURN p",
	"MATCH p = (a {id:'lb-1'})-[r* ALL WSHORTEST(via) 1..4]->(b {id:'role-2'}) RETURN p",
	"MATCH p = (a {id:'lb-1'})-[r* WSHORTEST(nosuch) 1..4]->(b {id:'role-2'}) RETURN p",
	// openCypher path functions are not in Ladybug's grammar.
	"MATCH p = shortestPath((a {id:'lb-1'})-[*1..4]->(b {id:'role-2'})) RETURN p",
	"MATCH p = allShortestPaths((a {id:'lb-1'})-[*1..4]->(b {id:'role-2'})) RETURN p",
	"MATCH (x:Asset) MATCH p = shortestPath((a {id:'lb-1'})-[*1..4]->(b)) RETURN p",
	"MATCH shortestPath((a {id:'lb-1'})-[*1..4]->(b)) RETURN b",
	// SHORTEST takes a lower bound of 1 only.
	"MATCH (a {id:'lb-1'})-[r* SHORTEST 2..4]->(b) RETURN b.id",
	"MATCH (a {id:'repo-1'})-[r* ALL SHORTEST 2..3]->(b) RETURN b.id",
	"MATCH (a {id:'lb-1'})-[r* SHORTEST 0..2]->(b) RETURN b.id",
	"MATCH (a {id:'lb-1'})-[r* SHORTEST 2]->(b) RETURN b.id",
	"MATCH (a {id:'lb-1'})-[r* SHORTEST]->(b) RETURN b.id",
	"MATCH (a {id:'sg-1'})-[r* ALL SHORTEST 1..4]-(b) RETURN b.id, length(r)",
	// TRAIL matches Ladybug; ACYCLIC does on acyclic data (see the
	// deviation test below).
	"MATCH (a {id:'ec2-1'})-[r* TRAIL 1..3]-(b) RETURN b.id, length(r)",
	"MATCH (a {id:'sg-1'})-[r* TRAIL 0..4]-(b) RETURN b.id, length(r)",
	"MATCH (a {id:'sg-2'})-[r* TRAIL 1..3]-(b) RETURN b.id, length(r)",
	"MATCH (a {id:'lb-1'})-[r* ACYCLIC 1..3]->(b) RETURN b.id, length(r)",
	// Quantifiers are named as Kùzu's lambda rewrite; comprehensions do not
	// exist in its grammar.
	"RETURN all(x IN [1,2] WHERE x > 0), any(x IN [1,2] WHERE x > 1), none(x IN [1,2] WHERE x > 5), single(x IN [1,2] WHERE x = 1)",
	"RETURN all(x IN [] WHERE x > 0), any(x IN [null] WHERE x > 1), all(x IN [1, null] WHERE x > 0)",
	"RETURN [x IN [1,2,3] WHERE x > 1]",
	"RETURN [x IN [1,2,3] | x + 1]",
	"WITH 2 AS x RETURN [x IN [1,2,3] | x + 1]",
	"MATCH (a:Asset {id:'lb-1'}) RETURN [(a)-[:HasRole]->(b) | b.id]",
	// ORDER BY a node, rel, path, list or struct is refused.
	"MATCH (a)-[r]->(b) RETURN a.id ORDER BY r",
	"MATCH p = (a)-[r]->(b) RETURN a.id ORDER BY p",
	"MATCH (a:Asset) RETURN a.id ORDER BY [a.id]",
	"MATCH (a:Asset) RETURN a.id ORDER BY {k: a.id}",
	"MATCH (a:Asset) WITH a ORDER BY a LIMIT 2 RETURN a.id",
	"MATCH (a:Asset) RETURN collect(a.id) AS c ORDER BY c",
	// \xHH is kept as written; \u and \U decode.
	`RETURN size('\x00z') AS n, '\x41' AS a, '\u0041' AS b, '\U00000041' AS c`,
	// Walks nothing reads, under a projection that does not count rows,
	// match as sets of endpoints (reach.go): the rows are the same.
	"MATCH (a {id:'repo-1'})-[*1..3]-(b) RETURN DISTINCT b.id",
	"MATCH (a)-[r*0..2]-(b) RETURN a.id, min(b.id), max(b.id), count(DISTINCT b)",
	"MATCH (a:Repo)-[*1..3]->(b)-[:CanAssume]->(c) RETURN collect(DISTINCT c.id)",
	"MATCH (a)-[*2..3]->()-[r]->() RETURN DISTINCT label(r)",
	"MATCH (a:Asset) WHERE EXISTS { MATCH (a)-[*1..4]-(b:IamRole) } RETURN a.id",
	"MATCH (a {id:'repo-1'})-[r*1..3 (e, n | WHERE n.provider = 'aws')]->(b) RETURN DISTINCT b.id",
	"MATCH (a {id:'repo-1'})-[*1..3]-(b) RETURN b.id, count(*)",
	// A zero-length walk starts only from a table the rels join.
	"MATCH (a)-[r*0..2]-(b) WHERE a.id = 'schema' RETURN a.id, b.id, length(r)",
	// A selective filter far down a chain anchors it.
	"MATCH (a1:Repo)-[*1..3]->(n2)-[]->(n4) WHERE n4.id ENDS WITH '-2' RETURN n2.id, n4.id",
	// A parameter the run does not supply fails it.
	"RETURN $p",
	"MATCH (n:Asset) WHERE n.score > $p RETURN count(*)",
}

// Known corpus difference, not a dialect gap: on the synthetic graph the
// shipped named query shared_iam_identity differs between the engines only
// in which rows tie on score at its WITH … ORDER BY … LIMIT cut. The query
// stays as shipped; the differential harness's comparator owns the rule for
// tie groups at a LIMIT.
// TestEngineParity_ParamWidths: a trusted parameter keeps its Go width as
// its Kùzu type (int32 is INT32, uint64 UINT64, float32 FLOAT), with the
// casts and names that follow.
func TestEngineParity_ParamWidths(t *testing.T) {
	assets, edges, sigs := parityFixture()
	engs := openParityEngines(t, assets, edges, sigs)
	for _, p := range []any{int32(5), uint64(5), uint(5), int8(5), int16(-3), uint8(200), uint32(5), float32(1.5), int64(5), 5} {
		for _, q := range []string{
			"RETURN $p AS v, typeof($p) AS t, $p + 1, $p * 2.0, $p = 5, $p < 1.5, -$p",
			"MATCH (a:Asset {id:'lb-1'}) RETURN a.score + $p, a.score = $p, $p IN [5, 6], [$p, 1]",
			"RETURN avg($p), min($p), to_string($p), $p / 2, $p % 3",
		} {
			if diff := diffEngines(engs, q, map[string]any{"p": p}, false); diff != "" {
				t.Errorf("%T %s\n%s", p, q, diff)
			}
		}
	}
}

func TestEngineParity_Gaps(t *testing.T) {
	assets, edges, sigs := parityFixture()
	engs := openParityEngines(t, assets, edges, sigs)
	for _, q := range gapQueries {
		if diff := diffEngines(engs, q, nil, true); diff != "" {
			t.Errorf("%s\n%s", q, diff)
		}
	}
}

// TestEngineParity_AcyclicDeviation pins a deliberate deviation. Ladybug's
// * ACYCLIC returns walks that repeat a node once the graph has a cycle (a
// self-loop, or a node reached back over parallel or reversed rels): on
// sg-2's self-loop it returns sg-2, sg-2, sg-2 as acyclic. The native engine
// returns only paths without a repeated node, the source included. Both
// accept the same queries.
func TestEngineParity_AcyclicDeviation(t *testing.T) {
	assets, edges, sigs := parityFixture()
	engs := openParityEngines(t, assets, edges, sigs)
	cases := []struct {
		q              string
		ladybug, nativ string
	}{
		{"MATCH (a {id:'sg-2'})-[r* ACYCLIC 1..3]->(b) RETURN count(*)", "3", "0"},
		{"MATCH (a {id:'sg-1'})-[r* ACYCLIC 1..4]-(b) RETURN count(*)", "33", "5"},
		{"MATCH (a {id:'ec2-1'})-[r* ACYCLIC 1..3]-(b) RETURN count(*)", "22", "8"},
	}
	for _, c := range cases {
		for i, want := range []string{c.ladybug, c.nativ} {
			res := runParityQuery(engs[i], c.q, nil, true)
			if res.class != "ok" || len(res.rows) != 1 || rowText(res.rows[0]) != want {
				t.Errorf("%s on %s: got %s %v, want %s", c.q, parityEngines[i].name, res.class, res.rows, want)
			}
		}
	}
}

// rowText renders a row's values as %#v, joined by " | ".
func rowText(vals []any) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = fmt.Sprintf("%#v", v)
	}
	return strings.Join(parts, " | ")
}
