package graphstore

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/cypher/corpus"
)

// parityWorld is one graph loaded into both engines, with what the corpus
// and the generator need to aim at it.
type parityWorld struct {
	name   string
	engs   []GraphEngine
	graph  *parityGraph
	params map[string]any      // the corpus's $parameters, bound to this graph
	values map[string][]string // sample property values for the generator
}

// parityWorlds are the graphs the harness compares on: the hand-written
// fixture, the seeded synthetic graph, and (not under -short) a larger
// synthetic graph.
func parityWorlds(t *testing.T) []*parityWorld {
	t.Helper()
	worlds := []*parityWorld{}
	assets, edges, sigs := parityFixture()
	worlds = append(worlds, openParityWorld(t, "fixture", assets, edges, sigs))
	assets, edges, sigs = syntheticGraph(7, 40, 60)
	worlds = append(worlds, openParityWorld(t, "synthetic", assets, edges, sigs))
	worlds = append(worlds, syncedParityWorld(t, "synced", assets, edges, sigs))
	if !testing.Short() {
		assets, edges, sigs = syntheticGraph(11, 300, 500)
		worlds = append(worlds, openParityWorld(t, "large", assets, edges, sigs))
	}
	return worlds
}

// syncedParityWorld is the synthetic graph as production loads it: through
// SyncFromSources, so the asset filter, the propagated scores and the reach
// overlay are the Service's.
func syncedParityWorld(t *testing.T, name string, assets []asset.Asset, edges []asset.Edge, sigs map[string]NodeSignals) *parityWorld {
	t.Helper()
	w := serviceWorld{name: name, assets: assets, edges: edges, sigs: sigs}
	svcs := parityServices(t, w, ladybugFactory(1024, 0, 0), nativeFactory(1024, 0))
	for _, svc := range svcs {
		require.NoError(t, syncSteps(w)[0].run(t.Context(), svc))
	}
	return newParityWorld(t, name, []GraphEngine{svcs[0].db, svcs[1].db}, assets)
}

func openParityWorld(t *testing.T, name string, assets []asset.Asset, edges []asset.Edge, sigs map[string]NodeSignals) *parityWorld {
	t.Helper()
	return newParityWorld(t, name, openParityEngines(t, assets, edges, sigs), assets)
}

func newParityWorld(t *testing.T, name string, engs []GraphEngine, assets []asset.Asset) *parityWorld {
	t.Helper()
	w := &parityWorld{name: name, engs: engs, values: map[string][]string{}}
	var err error
	w.graph, err = loadParityGraph(w.engs[0])
	require.NoError(t, err)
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
	// Sample values come from the loaded nodes, not the assets: a sync
	// filters assets, and an id with no node is one liblbug can crash on
	// (TestParityDeviation_AllShortestToNoNode).
	scan := runParityQuery(engs[0], "MATCH (n) RETURN n", nil, false)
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

// paritySuite counts what one run compared and reports what diverged.
type paritySuite struct {
	t     *testing.T
	name  string
	stats parityStats
}

// fail reports a divergence and appends it to $GRAPH_PARITY_REPORT_DIR,
// which CI uploads when the job fails.
func (s *paritySuite) fail(id, q string, params map[string]any, d *parityDiff) {
	s.t.Helper()
	msg := fmt.Sprintf("[%s] %s\n%s\n", s.name, id, q)
	if len(params) > 0 {
		msg += fmt.Sprintf("params: %v\n", params)
	}
	msg += d.String() + "\n"
	s.t.Error(msg)
	writeParityReport(s.name, msg)
}

var reportMu sync.Mutex

func writeParityReport(name, msg string) {
	dir := os.Getenv("GRAPH_PARITY_REPORT_DIR")
	if dir == "" {
		return
	}
	reportMu.Lock()
	defer reportMu.Unlock()
	if os.MkdirAll(dir, 0o755) != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(dir, strings.ReplaceAll(name, "/", "_")+".txt"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = f.WriteString(msg + "\n")
}

func (s *paritySuite) log() {
	st := s.stats
	s.t.Logf("%s: %d compared, %d agree, %d rejected by both (%d with different messages), %d weak (inner LIMIT), %d with order unchecked, %d Ladybug LIMIT overruns, %d budget cut-point drifts, %d inconclusive (whole result over budget), %d cut by a timeout or memory",
		s.name, st.compared, st.ok, st.rejectedBoth, st.messageDrift, st.weak, st.orderUnchecked, st.limitOverrun, st.budgetDrift, st.inconclusive, st.resourceLimited)
}

// readParityCorpus is the committed corpus, any local saved-query exports
// (testdata/corpus/saved, gitignored) and the files in $GRAPH_PARITY_CORPUS
// (a path list of corpus files).
func readParityCorpus(t testing.TB) []corpus.Entry {
	t.Helper()
	patterns := []string{"../../cypher/testdata/corpus/*.cypher", "../../cypher/testdata/corpus/saved/*.cypher"}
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

// TestEngineParity_Corpus runs every shipped query on both engines over
// every parity world: as the caller-supplied Cypher lane runs it (parameters
// written in), and, for a query with parameters, on the trusted lane with
// them bound as typed values.
func TestEngineParity_Corpus(t *testing.T) {
	entries := readParityCorpus(t)
	for _, w := range parityWorlds(t) {
		t.Run(w.name, func(t *testing.T) {
			s := &paritySuite{t: t, name: "corpus/" + w.name}
			c := comparator{graph: w.graph, stats: &s.stats}
			ran, typed := 0, 0
			for _, e := range entries {
				q := substituteCorpusParams(e.Query, w.params)
				runA, runB := engineRunner(w.engs[0], nil, true), engineRunner(w.engs[1], nil, true)
				if d := c.compare(q, runA, runB); d != nil {
					s.fail(e.ID, q, nil, d)
				}
				if runA(q, false).class == "ok" {
					ran++
				}
				if corpusParamRE.MatchString(e.Query) {
					typed++
					params := map[string]any{}
					for _, m := range corpusParamRE.FindAllStringSubmatch(e.Query, -1) {
						params[m[1]] = w.params[m[1]]
					}
					if d := c.compare(e.Query, engineRunner(w.engs[0], params, false), engineRunner(w.engs[1], params, false)); d != nil {
						s.fail(e.ID+" (typed params)", e.Query, params, d)
					}
				}
			}
			s.log()
			t.Logf("corpus: %d queries, %d ran, %d with typed parameters", len(entries), ran, typed)
			require.Greater(t, ran, 150, "most of the corpus must run")
		})
	}
}
