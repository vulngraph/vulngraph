package graphstore

// The graph regression suite: every corpus query, a seeded set of generated
// queries, the pinned dialect queries and the Service's answers, run on the
// native engine over fixed graphs and checked against golden answers in
// testdata/golden. A change that moves any answer fails here; when the change
// is intended, rewrite the goldens and review the diff:
//
//	go test ./internal/app/graphstore -run Regression -update-golden

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/cypher"
	"github.com/vulngraph/vulngraph/internal/cypher/corpus"
	"github.com/vulngraph/vulngraph/internal/testutil/golden"
	"github.com/vulngraph/vulngraph/internal/testutil/graphparity"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/golden from the native engine's answers")

// goldenSuite collects one suite's answers by id and checks them against
// testdata/golden/<name>.json.
type goldenSuite struct {
	t    *testing.T
	name string
	got  map[string]string
}

func newGolden(t *testing.T, name string) *goldenSuite {
	return &goldenSuite{t: t, name: name, got: map[string]string{}}
}

func (g *goldenSuite) put(id, answer string) {
	if prev, dup := g.got[id]; dup && prev != answer {
		g.t.Fatalf("golden %s: id %q answered twice, differently", g.name, id)
	}
	g.got[id] = answer
}

// check compares the answers with testdata/golden/<name>.json, or
// rewrites it with -update-golden.
func (g *goldenSuite) check() {
	g.t.Helper()
	golden.Check(g.t, filepath.Join("testdata", "golden", strings.ReplaceAll(g.name, "/", "_")+".json"), g.got, *updateGolden)
}

// volatileRE matches a query whose rows depend on the clock or chance:
// only its class and columns are golden.
var volatileRE = regexp.MustCompile(`(?i)\b(random|current_date|current_timestamp|gen_random_uuid)\s*\(`)

// answer is a result's golden form: the class and message of an error, or
// the columns, the row count and a hash of the rows in the order returned
// (the native engine's order is deterministic for one graph).
func answer(q string, r parityResult) string {
	// Which bound a heavy query reaches first, memory or the clock, depends on the
	// host (the race detector's run is slower), so both are one pinned outcome.
	if r.class == "timeout" || strings.Contains(r.err, "exceeded a resource limit") {
		return "bounded: the engine stopped the query at a resource bound"
	}
	if r.class != "ok" {
		msg := r.err
		for _, p := range []string{"explore: invalid graph query: ", "compile: ", "run: "} {
			msg = strings.TrimPrefix(msg, p)
		}
		return r.class + ": " + msg
	}
	cols, _ := json.Marshal(r.cols)
	if volatileRE.MatchString(q) {
		return fmt.Sprintf("ok %s", cols)
	}
	h := sha256.New()
	for _, row := range r.rows {
		for _, v := range row {
			// The schema version is the registry fingerprint: a registry change
			// moves it, and it is not an answer this suite pins.
			h.Write([]byte(strings.ReplaceAll(cellString(v), SchemaVersion, "<schema-version>")))
			h.Write([]byte{0})
		}
		h.Write([]byte{'\n'})
	}
	out := fmt.Sprintf("ok %s rows=%d sha=%s", cols, len(r.rows), hex.EncodeToString(h.Sum(nil))[:16])
	if r.iterErr != "" {
		out += " then " + r.iterErr
	}
	return out
}

// regressionWorld is one fixed graph on the native engine, with what the
// corpus and the generator need to aim at it.
type regressionWorld struct {
	name   string
	eng    GraphEngine
	params map[string]any      // the corpus's $parameters, bound to this graph
	values map[string][]string // sample property values for the generator
}

// regressionWorlds are the hand-written fixture, a seeded synthetic graph,
// that graph loaded through the Service's sync, and (not under -short) a
// larger synthetic graph.
func regressionWorlds(t *testing.T) []*regressionWorld {
	t.Helper()
	assets, edges, sigs := parityFixture()
	worlds := []*regressionWorld{newRegressionWorld(t, "fixture", openRegressionEngine(t, assets, edges, sigs), assets)}
	assets, edges, sigs = syntheticGraph(7, 40, 60)
	worlds = append(worlds, newRegressionWorld(t, "synthetic", openRegressionEngine(t, assets, edges, sigs), assets))
	w := serviceWorld{name: "synced", assets: assets, edges: edges, sigs: sigs}
	svc := regressionService(t, w)
	require.NoError(t, syncSteps(w)[0].run(t.Context(), svc))
	worlds = append(worlds, newRegressionWorld(t, "synced", svc.db, assets))
	if !testing.Short() {
		assets, edges, sigs = syntheticGraph(11, 300, 500)
		worlds = append(worlds, newRegressionWorld(t, "large", openRegressionEngine(t, assets, edges, sigs), assets))
	}
	return worlds
}

func newRegressionWorld(t *testing.T, name string, eng GraphEngine, assets []asset.Asset) *regressionWorld {
	t.Helper()
	w := &regressionWorld{name: name, eng: eng, values: map[string][]string{}}
	firstOf := func(types ...string) []string {
		var ids []string
		for _, typ := range types {
			for _, a := range assets {
				if a.Type == typ {
					ids = append(ids, a.ID)
				}
			}
		}
		if len(ids) == 0 {
			ids = []string{"x"}
		}
		return ids
	}
	seed := firstOf("load_balancer", "ec2_instance")[0]
	roles := firstOf("iam_role")
	w.params = map[string]any{
		"id": seed, "src_id": seed, "seed_id": seed, "asset_id": seed,
		"dst_id": roles[len(roles)-1], "role_id": roles[0], "repo_id": firstOf("github_repo")[0],
		"account_id": firstOf("cloud_account")[0], "threshold": int64(50),
		"name": "log4j", "classification": "pii",
	}
	scan := runParityQuery(eng, "MATCH (n) RETURN n", nil, false)
	require.Equal(t, "ok", scan.class, scan.err)
	for _, row := range scan.rows {
		n, ok := row[0].(explore.NodeValue)
		if !ok || n.Label == "_SchemaMeta" {
			continue
		}
		for _, k := range []string{"id", "name", "type", "account_id", "region", "provider"} {
			if v, ok := n.Properties[k].(string); ok {
				w.values[k] = append(w.values[k], v)
			}
		}
	}
	return w
}

// readParityCorpus is the committed corpus, any local saved-query exports
// (testdata/corpus/saved, gitignored, so not golden) and the files in
// $GRAPH_PARITY_CORPUS.
func readParityCorpus(t testing.TB) []corpus.Entry {
	t.Helper()
	patterns := []string{"../../cypher/testdata/corpus/*.cypher"}
	if extra := os.Getenv("GRAPH_PARITY_CORPUS"); extra != "" {
		patterns = append(patterns, filepath.SplitList(extra)...)
	}
	entries, err := corpus.ReadFiles(patterns...)
	require.NoError(t, err)
	require.NotEmpty(t, entries)
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	return entries
}

var corpusParamRE = regexp.MustCompile(`\$(\w+)`)

// substituteCorpusParams writes each $param as a literal, as the named
// queries' substituteParams does.
func substituteCorpusParams(q string, params map[string]any) string {
	return corpusParamRE.ReplaceAllStringFunc(q, func(m string) string {
		switch v := params[m[1:]].(type) {
		case string:
			return "'" + v + "'"
		case nil:
			return "'x'"
		default:
			return fmt.Sprint(v)
		}
	})
}

// TestGraphRegression_Corpus runs every shipped query over every world: on
// the caller-supplied Cypher lane with its parameters written in, and, for a
// query with parameters, on the trusted lane with them bound as typed values.
func TestGraphRegression_Corpus(t *testing.T) {
	entries := readParityCorpus(t)
	for _, w := range regressionWorlds(t) {
		t.Run(w.name, func(t *testing.T) {
			g := newGolden(t, "corpus/"+w.name)
			ran := 0
			for _, e := range entries {
				q := substituteCorpusParams(e.Query, w.params)
				r := runParityQuery(w.eng, q, nil, true)
				if r.class == "ok" {
					ran++
				}
				g.put(e.ID, answer(q, r))
				if corpusParamRE.MatchString(e.Query) {
					params := map[string]any{}
					for _, m := range corpusParamRE.FindAllStringSubmatch(e.Query, -1) {
						params[m[1]] = w.params[m[1]]
					}
					g.put(e.ID+" (typed params)", answer(e.Query, runParityQuery(w.eng, e.Query, params, false)))
				}
			}
			g.check()
			require.Greater(t, ran, 150, "most of the corpus must run")
		})
	}
}

// generatedPerWorld is how many generated queries each world answers.
const generatedPerWorld = 400

// TestGraphRegression_Generated runs seeded, schema-aware random queries over
// every world, each with its golden answer.
func TestGraphRegression_Generated(t *testing.T) {
	for _, w := range regressionWorlds(t) {
		t.Run(w.name, func(t *testing.T) {
			g := newGolden(t, "generated/"+w.name)
			gen := graphparity.NewGenerator(uint64(len(w.name))*7919+1, w.values)
			for i := range generatedPerWorld {
				q := gen.Next()
				_, err := cypher.Parse(q.Text)
				require.NoError(t, err, "a generated query must parse: %s", q.Text)
				id := fmt.Sprintf("%04d %s", i, q.Text)
				if q.Params == nil {
					g.put(id, answer(q.Text, runParityQuery(w.eng, q.Text, nil, true)))
				} else {
					g.put(id, answer(q.Text, runParityQuery(w.eng, q.Text, q.Params, false)))
				}
			}
			g.check()
		})
	}
}

// pinnedQueries are the dialect's measured quirks and gaps, run on the
// fixture: each answer was checked against the reference engine when it was
// pinned.
func pinnedQueries() map[string][]string {
	return map[string][]string{"quirks": parityQueries, "gaps": gapQueries, "functions": funcQueries, "time": timeQueries}
}

// TestGraphRegression_Pinned answers every pinned query on the fixture.
func TestGraphRegression_Pinned(t *testing.T) {
	assets, edges, sigs := parityFixture()
	eng := openRegressionEngine(t, assets, edges, sigs)
	for name, qs := range pinnedQueries() {
		t.Run(name, func(t *testing.T) {
			g := newGolden(t, "pinned/"+name)
			for _, q := range qs {
				g.put(q, answer(q, runParityQuery(eng, q, nil, true)))
			}
			g.check()
		})
	}
}

// TestGraphRegression_ParamWidths: a trusted parameter keeps its Go width as
// its type (int32 is INT32, uint64 UINT64, float32 FLOAT), with the casts and
// column names that follow.
func TestGraphRegression_ParamWidths(t *testing.T) {
	assets, edges, sigs := parityFixture()
	eng := openRegressionEngine(t, assets, edges, sigs)
	g := newGolden(t, "pinned/param_widths")
	for _, p := range []any{int32(5), uint64(5), uint(5), int8(5), int16(-3), uint8(200), uint32(5), float32(1.5), int64(5), 5} {
		for _, q := range []string{
			"RETURN $p AS v, typeof($p) AS t, $p + 1, $p * 2.0, $p = 5, $p < 1.5, -$p",
			"MATCH (a:Asset {id:'lb-1'}) RETURN a.score + $p, a.score = $p, $p IN [5, 6], [$p, 1]",
			"RETURN avg($p), min($p), to_string($p), $p / 2, $p % 3",
		} {
			g.put(fmt.Sprintf("%T %s", p, q), answer(q, runParityQuery(eng, q, map[string]any{"p": p}, false)))
		}
	}
	g.check()
}

// TestGraphRegression_Service syncs a Service through the load, score
// refresh and signal refresh steps and checks, after each, the full node and
// rel scans and the battery of Service and RPC answers.
func TestGraphRegression_Service(t *testing.T) {
	for _, w := range serviceWorlds() {
		t.Run(w.name, func(t *testing.T) {
			g := newGolden(t, "service/"+w.name)
			svc := regressionService(t, w)
			for _, step := range syncSteps(w) {
				require.NoError(t, step.run(t.Context(), svc), step.name)
				if step.path != "" {
					require.Equal(t, step.path, svc.LastSyncPath(), "%s must take the %s path", step.name, step.path)
				}
				for _, q := range []string{"MATCH (n) RETURN n", "MATCH ()-[r]->() RETURN r"} {
					g.put(step.name+": "+q, answer(q, runParityQuery(svc.db, q, nil, false)))
				}
				battery := serviceBattery(t, svc, w)
				keys := make([]string, 0, len(battery))
				for k := range battery {
					keys = append(keys, k)
				}
				slices.Sort(keys)
				for _, k := range keys {
					sum := sha256.Sum256([]byte(battery[k]))
					g.put(step.name+": "+k, clip(battery[k], 200)+" sha="+hex.EncodeToString(sum[:8]))
				}
			}
			g.check()
		})
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
