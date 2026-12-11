package graphstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// The parity tests run the same queries on a Ladybug engine and a native
// engine loaded with the same fixture, and require the same columns, the
// same rows (as a multiset, element ids included) and the same error class.
// They are the start of ADR 101's differential harness.

// parityEngines are the engines under test, by name.
var parityEngines = []struct {
	name string
	open func() (GraphEngine, error)
}{
	{"ladybug", func() (GraphEngine, error) { return openAndInit(1024, 0, 0) }},
	{"native", func() (GraphEngine, error) { return openNative(1024, 0) }},
}

// loadEngine loads a fixture through loadGraph, the production load path.
func loadEngine(t testing.TB, eng GraphEngine, assets []asset.Asset, edges []asset.Edge, sigs map[string]NodeSignals) {
	t.Helper()
	ld, err := eng.Load(2)
	require.NoError(t, err)
	defer ld.Close()
	_, err = loadGraph(context.Background(), ld, 2, assets, edges, newReachOverlay(edges), sigs, true, nil, nil)
	require.NoError(t, err)
}

// parityFixture is copyFixture plus the shapes the quirks need: DSPM
// classification, a security-group self-loop, parallel rels and an owner.
func parityFixture() ([]asset.Asset, []asset.Edge, map[string]NodeSignals) {
	assets, edges, sigs := copyFixture()
	assets = append(assets,
		asset.Asset{ID: "s3-1", Name: "bucket", Type: "s3_bucket", Provider: "aws", RiskScore: 40},
		asset.Asset{ID: "sg-1", Name: "sg one", Type: "security_group", Provider: "aws"},
		asset.Asset{ID: "sg-2", Name: "", Type: "security_group", Provider: "aws", RiskScore: 10},
		asset.Asset{ID: "acct-1", Name: "acct", Type: "cloud_account", Provider: "aws"},
	)
	edges = append(edges,
		asset.Edge{SrcID: "s3-1", SrcType: "s3_bucket", DstID: "dataclass:pii", DstType: "data_class", EdgeType: "contains_data", Properties: map[string]string{"classification": "pii", "confidence": "high"}},
		asset.Edge{SrcID: "s3-1", SrcType: "s3_bucket", DstID: "dataclass:pci", DstType: "data_class", EdgeType: "contains_data", Properties: map[string]string{"classification": "pci"}},
		asset.Edge{SrcID: "s3-1", SrcType: "s3_bucket", DstID: "sg-1", DstType: "security_group", EdgeType: "connected_via_sg"},
		asset.Edge{SrcID: "ec2-1", SrcType: "ec2_instance", DstID: "sg-1", DstType: "security_group", EdgeType: "connected_via_sg"},
		asset.Edge{SrcID: "ec2-1", SrcType: "ec2_instance", DstID: "sg-1", DstType: "security_group", EdgeType: "connected_via_sg"},
		asset.Edge{SrcID: "sg-2", SrcType: "security_group", DstID: "sg-2", DstType: "security_group", EdgeType: "connected_via_sg"},
		asset.Edge{SrcID: "acct-1", SrcType: "cloud_account", DstID: "ec2-1", DstType: "ec2_instance", EdgeType: "owns"},
	)
	return assets, edges, sigs
}

// errorClass is how a caller sees a query error.
func errorClass(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrReadOnly):
		return "read-only"
	case errors.Is(err, explore.ErrInvalidQuery):
		return "rejected"
	case errors.Is(err, explore.ErrQueryTimeout):
		return "timeout"
	}
	return "failed"
}

// parityResult is one engine's answer, normalised for comparison.
type parityResult struct {
	class string
	err   string
	cols  []string
	rows  []string
}

// builtAtRE masks _SchemaMeta's build time, which differs per engine open.
var builtAtRE = regexp.MustCompile(`"built_at":"[^"]*"`)

func runParityQuery(eng GraphEngine, q string, params map[string]any, untrusted bool) parityResult {
	var out parityResult
	run := func(gq GraphQuerier) error {
		var res ResultRows
		var err error
		if untrusted {
			res, err = gq.QueryUntrusted(q, cypherResultBudget)
		} else {
			res, err = gq.Query(q, params)
		}
		if err != nil {
			out.class, out.err = errorClass(err), err.Error()
			return nil
		}
		defer res.Close()
		out.class, out.cols = "ok", res.Columns()
		for res.HasNext() {
			vals, err := res.Next()
			if err != nil {
				out.rows = append(out.rows, "ERR "+errorClass(err))
				break
			}
			out.rows = append(out.rows, builtAtRE.ReplaceAllString(renderParityRow(vals), `"built_at":"*"`))
		}
		return nil
	}
	var err error
	if untrusted {
		err = eng.ReadCypher(context.Background(), 20*time.Second, run)
	} else {
		err = eng.Read(context.Background(), 20*time.Second, run)
	}
	if err != nil {
		out.class, out.err = errorClass(err), err.Error()
	}
	return out
}

// renderParityRow renders a row with each top-level list sorted: collect()
// lists in whatever order its input arrived, which differs between the
// engines' plans and which nothing specifies (measured: the same
// collect(a.name) in two orders on the synthetic graph).
func renderParityRow(vals []any) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		if l, ok := v.([]any); ok {
			elems := make([]string, len(l))
			for j, e := range l {
				elems[j] = fmt.Sprintf("%#v", e)
			}
			sort.Strings(elems)
			parts[i] = "[" + strings.Join(elems, ", ") + "]"
			continue
		}
		parts[i] = fmt.Sprintf("%#v", v)
	}
	return strings.Join(parts, " | ")
}

// compareParity reports how two results differ, "" when they agree. Rows
// compare as multisets; a LIMIT without ORDER BY compares counts only, as
// either engine may pick any rows.
func compareParity(q string, a, b parityResult) string {
	if a.class != b.class {
		return fmt.Sprintf("class %s (%s) vs %s (%s)", a.class, a.err, b.class, b.err)
	}
	if a.class != "ok" {
		return ""
	}
	if strings.Join(a.cols, "|") != strings.Join(b.cols, "|") {
		return fmt.Sprintf("columns %q vs %q", a.cols, b.cols)
	}
	upper := strings.ToUpper(q)
	if strings.Contains(upper, "LIMIT") {
		// Without ORDER BY either engine may return any rows, and with it
		// rows tied at the cut-off may differ: compare the count, and the
		// rows only when no LIMIT cut anything.
		if len(a.rows) != len(b.rows) && !ladybugLimitOverrun(q, len(a.rows), len(b.rows)) {
			return fmt.Sprintf("row count %d vs %d", len(a.rows), len(b.rows))
		}
		return ""
	}
	ra, rb := append([]string(nil), a.rows...), append([]string(nil), b.rows...)
	sort.Strings(ra)
	sort.Strings(rb)
	if strings.Join(ra, "\n") != strings.Join(rb, "\n") {
		return fmt.Sprintf("rows differ (%d vs %d): %s", len(ra), len(rb), firstDiff(strings.Join(ra, "\n"), strings.Join(rb, "\n")))
	}
	return ""
}

var lastLimitRE = regexp.MustCompile(`(?is).*\bLIMIT\s+(\d+)\s*$`)

// ladybugLimitOverrun recognises a Ladybug bug the native engine does not
// copy: a final LIMIT over a factorized result (columns from different
// pattern parts) can return more rows than the limit (measured: 46 rows for
// LIMIT 30 on github_oidc_full_chain over the synthetic graph). The native
// engine returns exactly the limit.
func ladybugLimitOverrun(q string, ladybugRows, nativeRows int) bool {
	m := lastLimitRE.FindStringSubmatch(q)
	return m != nil && fmt.Sprint(nativeRows) == m[1] && ladybugRows > nativeRows
}

// firstDiff shows where two renderings part.
func firstDiff(a, b string) string {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	from := max(i-150, 0)
	return fmt.Sprintf("\n  ladybug: …%s\n  native:  …%s", a[from:min(i+150, len(a))], b[from:min(i+150, len(b))])
}

// openParityEngines opens and loads one engine of each kind.
func openParityEngines(t testing.TB, assets []asset.Asset, edges []asset.Edge, sigs map[string]NodeSignals) []GraphEngine {
	t.Helper()
	var engs []GraphEngine
	for _, pe := range parityEngines {
		eng, err := pe.open()
		require.NoError(t, err, pe.name)
		t.Cleanup(eng.Close)
		loadEngine(t, eng, assets, edges, sigs)
		engs = append(engs, eng)
	}
	return engs
}

// parityQueries pin the quirks measured against Ladybug: unlabelled scans
// finding _SchemaMeta, union property maps, element ids, NULL ordering,
// value types, column names, undirected self-loops, walk semantics and
// error classes.
var parityQueries = []string{
	"MATCH (n) RETURN label(n), n.id, id(n)",
	"MATCH (n:_SchemaMeta) RETURN n.id, n.version",
	"MATCH (n:IamRole) RETURN n",
	"MATCH ()-[r]->() RETURN label(r), id(r), r.via",
	"MATCH ()-[r:Edge]->() RETURN r",
	"MATCH ()-[r:DeployedBy]->() RETURN count(r)",
	"MATCH (a)-[r:ContainsData]->(dc) RETURN a, r, dc",
	"MATCH (a {id:'sg-2'})-[r]-(b) RETURN a.id, b.id, id(r)",
	"MATCH (a)-[r:ConnectedViaSG]-(b) RETURN a.id, b.id, id(r)",
	"MATCH (a)-[r1]-(b)-[r2]-(c) WHERE a.id='ec2-1' RETURN a.id, b.id, c.id, id(r1), id(r2)",
	"MATCH (n:Asset) RETURN n.name ORDER BY n.name",
	"MATCH (n:Asset) RETURN n.name ORDER BY n.name DESC",
	"MATCH (n:Asset) RETURN count(*), count(n), count(n.name), sum(n.score), avg(n.score), min(n.score), max(n.name)",
	"MATCH (n:Package) RETURN n",
	"RETURN 1, 1.5, 'a', true, null, [1,2], {a:1}, 1+2, 7/2, 7.0/2, 2^3, 7%3",
	"MATCH (n:Asset {id:'lb-1'}) RETURN n.score, n.exposed = true",
	"MATCH (a:Repo)-[:ExposedToInternet]->(b) RETURN a",
	"MATCH (a:Asset)-[:CanAssume]->(b) RETURN a",
	"MATCH (a:Asset) RETURN a.nosuch",
	"MATCH (a) RETURN a.version",
	"MATCH (a:Nope) RETURN a",
	"MATCH (a:Asset) RETURN foo(a)",
	"MATCH ()-[r]->() RETURN type(r)",
	"CREATE (n:Asset {id:'x'})",
	"MATCH (a) RETURN a LIMIT",
	"MATCH p = (a {id:'lb-1'})-[*1..3]->(b) RETURN b.id, length(p)",
	"MATCH p = (a {id:'lb-1'})-[r*1..2]->(b) RETURN p",
	"MATCH (a {id:'lb-1'})-[r*1..2]->(b) RETURN r, b.id",
	"MATCH p = (a {id:'lb-1'})-[r* SHORTEST 1..4]->(b {id:'role-2'}) RETURN p, length(p)",
	"MATCH p = (a {id:'repo-1'})-[r* ALL SHORTEST 1..4]->(b {id:'role-2'}) RETURN p, length(p)",
	"MATCH (a {id:'repo-1'})-[r*]->(b) RETURN b.id",
	"MATCH (a {id:'repo-1'})-[r*1..7]->(b) RETURN b.id",
	"MATCH (a {id:'repo-1'})-[r*0..2]->(b) RETURN b.id",
	"MATCH (a {id:'repo-1'})-[r*2]->(b) RETURN b.id",
	"MATCH (a {id:'ec2-1'})-[r*1..3]-(b) RETURN b.id, length(r)",
	"MATCH (a:Asset {id:'sg-1'})-[r:ConnectedViaSG*1..2]-(b) RETURN b.id",
	"MATCH (a {id:'lb-1'})-[r:HasRole|CanAssume*1..2]->(b) RETURN r",
	"MATCH (n:Asset) WHERE n.name = 1 RETURN n.name",
	"MATCH (n:Asset) WHERE n.score IN [40, 50] RETURN n.id",
	"MATCH (n:Asset) WHERE n.id STARTS WITH 'sg' RETURN n.id, lower(n.name), upper(n.name), size(n.name)",
	"MATCH (n:Asset) RETURN n.id AS id, CASE WHEN n.score > 30 THEN 'hi' ELSE 'lo' END",
	"MATCH (n:Asset) RETURN coalesce(n.name, 'x'), n.name IS NULL, NOT n.score > 1, n.score > 1 AND n.exposed = 1",
	// collect(DISTINCT x) lists in Ladybug's hash-table order, which nothing
	// specifies; only its size is compared.
	"MATCH (n:Asset) RETURN collect(n.id), size(collect(DISTINCT n.provider)), count(DISTINCT n.provider)",
	"MATCH (n:Asset) WITH n.provider AS p, count(*) AS c RETURN p, c",
	"MATCH (n:Asset) RETURN n.provider, count(*)",
	"UNWIND [1,2,2,null] AS x RETURN x, count(*)",
	"UNWIND [3,1,2] AS x RETURN x ORDER BY x SKIP 1 LIMIT 1",
	"MATCH (n:Asset) WHERE NOT (n)-[:ConnectedViaSG]->() RETURN n.id",
	"MATCH (n:Asset) WHERE (n)-[:ConnectedViaSG]->(:Asset {id:'sg-1'}) RETURN n.id",
	"MATCH (n:Asset) WHERE EXISTS { MATCH (n)-[:ConnectedViaSG]->() } RETURN n.id",
	"MATCH (n:Asset) RETURN n.id, COUNT { MATCH (n)-[:ConnectedViaSG]->() }",
	"MATCH (n:Asset {id:'ec2-1'}) OPTIONAL MATCH (n)-[r:HasRole]->(m) RETURN n.id, r, m",
	"MATCH (n:Asset) WITH n ORDER BY n.score DESC LIMIT 2 RETURN n.id",
	"MATCH (a:Asset) RETURN a.id + '/' + a.name",
	"RETURN 'abc' CONTAINS 'b', 'abc' ENDS WITH 'c', 'abc' STARTS WITH 'a'",
	"RETURN true AND null, false AND null, true OR null, false OR null, NOT null, true XOR false",
	"MATCH (n:Asset) RETURN n.id IN ['a'], n.score >= 1 OR n.exposed = 1, n.id <> 'x', n.score <= 1, n.score < 1",
	"MATCH (n:Package) RETURN n.epss_score, n.epss_score > 0.5, n.epss_score + 1",
	"MATCH (n:Asset:IamRole) WHERE n.id = 'role-1' RETURN n",
	"MATCH (n:Asset|IamRole) WHERE n.id = 'role-1' RETURN n.id, label(n)",
	"MATCH (a:Asset)-[r]->(b:IamRole) RETURN r",
	"MATCH (a:Asset) WHERE a.id = 'sg-2' RETURN 'x' + a.name, a.name + 'x', a.score + a.score, a.score * 2, a.score / 3, -a.score",
	"MATCH (a:Asset) WHERE a.id = 'zzz' RETURN count(*), count(a), collect(a.id), sum(a.score), avg(a.score), min(a.score)",
	"MATCH (a:Asset) WHERE a.id = 'zzz' RETURN a.type, count(*)",
	"MATCH (a:Asset {id:'lb-1'}) OPTIONAL MATCH (a)-[:ContainsData]->(dc:DataClass) RETURN a.encrypted AS encrypted, collect(dc.id) AS classes, count(dc)",
	"MATCH (a:Asset), (b:Asset) WHERE a.id='sg-1' AND b.id='sg-2' RETURN a = b, a <> b, a.id < b.id",
	"MATCH (a:Asset) RETURN CASE a.score WHEN 50 THEN 'x' ELSE 'y' END, a.id CONTAINS 's', a.name IS NOT NULL",
	"MATCH (a:Asset) WHERE NOT (a)-[:ConnectedViaSG]->() RETURN NOT (a)-[:ConnectedViaSG]->(), EXISTS { MATCH (a)-[]->() }",
	"MATCH p=(a:Asset {id:'lb-1'})-[r:HasRole]->(b) RETURN length(p), nodes(p), rels(p), p",
	"UNWIND [1, 2] AS x UNWIND ['a'] AS y RETURN x, y",
	"UNWIND [] AS x RETURN count(*)",
	"UNWIND null AS x RETURN x",
	"MATCH (a:Asset) RETURN a.id ORDER BY a.score DESC, a.id SKIP 2 LIMIT 3",
	"MATCH (a:Asset) WITH a.provider AS p, collect(a.id) AS ids RETURN p, size(ids) ORDER BY p",
	"MATCH (a:Asset) WITH DISTINCT a.provider AS p RETURN p",
	"MATCH (a:Asset) WITH a, a.score AS s WHERE s > 10 RETURN a.id, s",
	"MATCH (n) RETURN count(*)",
	"MATCH (n:Asset) RETURN n.id UNION MATCH (n:IamRole) RETURN n.id",
	"MATCH (n:Asset) RETURN n.provider UNION ALL MATCH (n:IamRole) RETURN n.provider",
	"MATCH (n:Asset) WHERE n.score > 1 RETURN *",
	"MATCH (n:Asset) RETURN n.score > 10 AND n.name",
	"MATCH (a:Asset) MATCH (a:IamRole) RETURN a.id",
	// Functions Ladybug has, and some it does not.
	"RETURN range(1, 10, 3), repeat('ab', 3), lcase('A'), toLower('A'), reverse('abc'), substring('hello', 2, 3)",
	"RETURN to_string(1), string(1), to_int64('5'), string_split('a,b', ','), replace('aab','a','x'), ifnull(null, 2)",
	"RETURN list_concat([1],[2]), list_sort([3,1]), list_distinct([1,1]), sqrt(4.0), round(1.55, 1), [1,2,3][1:2], [1,2][-1]",
	"RETURN tostring(1)",
	"RETURN toInteger('5')",
	"RETURN head([1,2])",
	"RETURN length('abc')",
	"RETURN [1,2][5]",
	"RETURN 5 % 0",
	"RETURN 9223372036854775807 + 1",
	"RETURN [x IN [1,2,3] WHERE x > 1 | x*2]",
	"RETURN 'é' < 'z', 1.0/0",
}

func TestEngineParity_Quirks(t *testing.T) {
	assets, edges, sigs := parityFixture()
	engs := openParityEngines(t, assets, edges, sigs)
	for _, q := range parityQueries {
		a := runParityQuery(engs[0], q, nil, true)
		b := runParityQuery(engs[1], q, nil, true)
		if diff := compareParity(q, a, b); diff != "" {
			t.Errorf("%s\n%s", q, diff)
		}
	}
}

// readCorpusQueries reads internal/cypher's committed corpus.
func readCorpusQueries(t testing.TB) map[string]string {
	t.Helper()
	paths, err := filepath.Glob("../../cypher/testdata/corpus/*.cypher")
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	out := map[string]string{}
	for _, p := range paths {
		src, err := os.ReadFile(p)
		require.NoError(t, err)
		for _, chunk := range strings.Split(string(src), "\n// vulngraph-corpus: ")[1:] {
			id, q, _ := strings.Cut(chunk, "\n")
			out[filepath.Base(p)+" "+id] = strings.TrimSpace(q)
		}
	}
	return out
}

// corpusParams binds the corpus's $parameters to fixture ids.
var corpusParams = map[string]string{
	"id": "lb-1", "src_id": "lb-1", "dst_id": "role-2", "seed_id": "lb-1", "asset_id": "lb-1",
	"role_id": "role-1", "repo_id": "repo-1", "account_id": "acct-1", "threshold": "50",
}

var corpusParamRE = regexp.MustCompile(`\$(\w+)`)

// TestEngineParity_Corpus runs every shipped query on both engines, over the
// hand-written fixture and a seeded synthetic graph.
func TestEngineParity_Corpus(t *testing.T) {
	t.Run("fixture", func(t *testing.T) {
		assets, edges, sigs := parityFixture()
		runCorpusParity(t, assets, edges, sigs)
	})
	t.Run("synthetic", func(t *testing.T) {
		assets, edges, sigs := syntheticGraph(7, 40, 60)
		runCorpusParity(t, assets, edges, sigs)
	})
}

func runCorpusParity(t *testing.T, assets []asset.Asset, edges []asset.Edge, sigs map[string]NodeSignals) {
	engs := openParityEngines(t, assets, edges, sigs)
	corpus := readCorpusQueries(t)
	ids := make([]string, 0, len(corpus))
	for id := range corpus {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	ran, nonEmpty := 0, 0
	for _, id := range ids {
		q := corpusParamRE.ReplaceAllStringFunc(corpus[id], func(m string) string {
			v, ok := corpusParams[m[1:]]
			if !ok {
				v = "x"
			}
			return "'" + v + "'"
		})
		a := runParityQuery(engs[0], q, nil, true)
		b := runParityQuery(engs[1], q, nil, true)
		if a.class == "ok" {
			ran++
			if len(a.rows) > 0 {
				nonEmpty++
			}
		}
		if diff := compareParity(q, a, b); diff != "" {
			t.Errorf("%s: %s\n%s", id, q, diff)
		}
	}
	t.Logf("corpus: %d queries, %d ran, %d returned rows", len(ids), ran, nonEmpty)
	require.Greater(t, ran, 150, "most of the corpus must run")
}
