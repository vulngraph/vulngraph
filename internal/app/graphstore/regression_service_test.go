package graphstore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/testutil/graphparity"
)

// The Service-level half of the harness (ADR 101: node columns, RPC
// responses and graph answers). A graph is synced into a graph-engine-backed
// and a native-backed Service, then refreshed in place (scores, then
// signals); after each step every node's columns, every RPC response and
// every graph answer must be the same. A third Service runs on teeEngine, so
// every query graphstore builds itself is compared too, with the parameters
// production passes.

// serviceWorld is one graph's sync inputs.
type serviceWorld struct {
	name   string
	assets []asset.Asset
	edges  []asset.Edge
	sigs   map[string]NodeSignals
}

func serviceWorlds() []serviceWorld {
	a, e, s := parityFixture()
	worlds := []serviceWorld{{"fixture", a, e, s}}
	a, e, s = syntheticGraph(7, 40, 60)
	worlds = append(worlds, serviceWorld{"synthetic", a, e, s})
	if !testing.Short() {
		a, e, s = syntheticGraph(13, 150, 250)
		worlds = append(worlds, serviceWorld{"large", a, e, s})
	}
	return worlds
}

// regressionService opens a native Service with the package inventory the
// inventory named queries read.
func regressionService(t *testing.T, w serviceWorld) *Service {
	t.Helper()
	svc, err := newService(nativeFactory(256, 0), 256<<20, "")
	require.NoError(t, err)
	t.Cleanup(svc.Close)
	svc.WithPackageInventory(fixtureInventory{assets: w.assets, edges: w.edges}, fixtureInventory{assets: w.assets, edges: w.edges})
	return svc
}

// The stubs hand each sync its own copy: the sync filters its input in place
// (filterEngineAssets), and the two Services read the same world.

// syncSteps are the three states ADR 101 compares: after load, after an
// in-place score refresh, after an in-place signal refresh. Each step syncs
// every service and returns the sync path each one took.
func syncSteps(w serviceWorld) []struct {
	name string
	run  func(ctx context.Context, svc *Service) error
	path string
} {
	rescored := graphparity.Rescore(w.assets)
	resignal := toNodeSignals(graphparity.Resignal(6, w.assets))
	return []struct {
		name string
		run  func(ctx context.Context, svc *Service) error
		path string
	}{
		{"load", func(ctx context.Context, svc *Service) error {
			return svc.SyncFromSources(ctx, 1, stubAssets{slices.Clone(w.assets)}, stubEdges{slices.Clone(w.edges)}, stubSignals{w.sigs})
		}, syncPathFull},
		{"score refresh", func(ctx context.Context, svc *Service) error {
			return svc.SyncFromSources(ctx, 2, stubAssets{slices.Clone(rescored)}, stubEdges{slices.Clone(w.edges)}, stubSignals{w.sigs})
		}, syncPathSignals},
		{"signal refresh", func(ctx context.Context, svc *Service) error {
			return svc.RefreshSignals(ctx, stubSignals{resignal})
		}, ""},
	}
}

// lastBuiltRE masks the build time, which differs per Service.
var lastBuiltRE = regexp.MustCompile(`"(last_built|last_built_at|LastBuiltAt)":"[^"]*"`)

// canonicalJSON encodes v with every array sorted by its elements'
// encodings: the Service's lists follow engine scan order where nothing
// orders them, and the parity is in their content.
func canonicalJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return "json error: " + err.Error()
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return "json error: " + err.Error()
	}
	out, _ := json.Marshal(sortArrays(generic))
	return lastBuiltRE.ReplaceAllString(string(out), `"$1":"*"`)
}

func sortArrays(v any) any {
	switch t := v.(type) {
	case []any:
		keys := make([]string, len(t))
		for i, e := range t {
			t[i] = sortArrays(e)
			b, _ := json.Marshal(t[i])
			keys[i] = string(b)
		}
		idx := make([]int, len(t))
		for i := range idx {
			idx[i] = i
		}
		sort.SliceStable(idx, func(a, b int) bool { return keys[idx[a]] < keys[idx[b]] })
		out := make([]any, len(t))
		for i, j := range idx {
			out[i] = t[j]
		}
		return out
	case map[string]any:
		for k, e := range t {
			t[k] = sortArrays(e)
		}
	}
	return v
}

// serviceBattery calls every Service answer the RPC and the in-process
// callers read, keyed by call, each rendered canonically.
func serviceBattery(t *testing.T, svc *Service, w serviceWorld) map[string]string {
	t.Helper()
	ctx := t.Context()
	out := map[string]string{}
	put := func(key string, v any, err error) {
		if err != nil {
			out[key] = "error " + errorClass(err) + ": " + err.Error()
			return
		}
		if res, ok := v.(explore.Result); ok && res.Truncated {
			v = resultShape(res)
		}
		out[key] = canonicalJSON(v)
	}
	ids := sampleIDs(w.assets, 12)
	repos := []string{}
	for _, a := range w.assets {
		if a.Type == "github_repo" && len(repos) < 5 {
			repos = append(repos, a.ID)
		}
	}

	for _, m := range []explore.NodeMatch{{IDs: append(slices.Clone(ids), "nope", InternetNodeID)}, {Types: []string{"ec2_instance", "iam_role", "k8s_pod"}}, {Provider: "aws"}, {Types: []string{"package"}}} {
		nodes, err := svc.MatchSeed(ctx, m, 2000)
		put(fmt.Sprintf("MatchSeed %+v", m), nodes, err)
	}
	for _, dir := range []explore.Direction{explore.DirectionOut, explore.DirectionIn, explore.DirectionBoth} {
		for _, types := range [][]string{nil, {"has_role", "can_assume", "exposed_to_internet"}} {
			e, n, tr, err := svc.Neighbors(ctx, ids, types, dir)
			put(fmt.Sprintf("Neighbors %s %v", dir, types), []any{e, n, tr}, err)
		}
	}
	a, r, p, err := svc.NodeCounts(ctx)
	put("NodeCounts", []int64{a, r, p}, err)
	dep, exp, err := svc.DeployedWorkloadExposed(ctx, repos)
	put("DeployedWorkloadExposed", []bool{dep, exp}, err)
	h, err := svc.GraphHealth(ctx)
	put("GraphHealth", h, err)
	for _, id := range ids {
		for depth := 1; depth <= 3; depth++ {
			n, err := svc.BlastRadiusCount(ctx, id, depth)
			put(fmt.Sprintf("BlastRadiusCount %s %d", id, depth), n, err)
		}
		sig, err := svc.NodeSignals(ctx, id)
		put("NodeSignals "+id, sig, err)
		ex, err := svc.IsExposedEdge(ctx, id)
		put("IsExposedEdge "+id, ex, err)
		_, inBlast := svc.BlastSeed(id)
		put("BlastSeed "+id, inBlast, nil)
	}
	for _, q := range NamedQueries {
		params := map[string]string{}
		for _, name := range q.Params {
			params[name] = namedQueryParam(name, w.assets, ids)
		}
		res, err := svc.RunNamedQuery(ctx, q.Name, params)
		put("RunNamedQuery "+q.Name, res, err)
	}
	reachable, total := svc.ReachabilityStats()
	put("ReachabilityStats", []int64{reachable, total}, nil)
	rows, ok := svc.NodeTableRows()
	put("NodeTableRows", []any{rows, ok}, nil)
	put("NodeCount", svc.NodeCount(), nil)

	// The RPC surface, as the serve pod reads it.
	mux := http.NewServeMux()
	NewHandler(svc).Register(mux)
	call := func(method, path string, body any, limited bool) {
		var buf bytes.Buffer
		if body != nil {
			require.NoError(t, json.NewEncoder(&buf).Encode(body))
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, method, path, &buf))
		var decoded any
		if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
			decoded = strings.TrimSpace(rec.Body.String())
		}
		if m, ok := decoded.(map[string]any); ok && (limited || m["truncated"] == true) {
			decoded = map[string]any{"truncated": m["truncated"], "columns": m["columns"]}
		}
		out["RPC "+method+" "+path+" "+canonicalJSON(body)] = fmt.Sprintf("%d %s", rec.Code, canonicalJSON(decoded))
	}
	call("GET", "/internal/graph/stats", nil, false)
	call("GET", "/internal/graph/health", nil, false)
	call("GET", "/internal/graph/ready", nil, false)
	call("GET", "/internal/graph/queries", nil, false)
	call("POST", "/internal/graph/seed", map[string]any{"ids": ids}, false)
	call("POST", "/internal/graph/seed", map[string]any{"types": []string{"iam_role"}, "limit": 7}, false)
	call("POST", "/internal/graph/neighbors", map[string]any{"ids": ids, "direction": "both"}, false)
	call("POST", "/internal/graph/cypher", map[string]any{"query": "MATCH (a:Asset)-[r]->(b) RETURN a, r, b LIMIT 20000"}, true)
	call("POST", "/internal/graph/cypher", map[string]any{"query": "MATCH (a:Asset) RETURN a.type, count(*)"}, false)
	call("POST", "/internal/graph/cypher", map[string]any{"query": "MATCH (a:Nope) RETURN a"}, false)
	for _, q := range NamedQueries {
		params := map[string]string{}
		for _, name := range q.Params {
			params[name] = namedQueryParam(name, w.assets, ids)
		}
		call("POST", "/internal/graph/queries/"+q.Name, map[string]any{"params": params}, false)
	}
	return out
}

// sampleIDs is n asset ids spread over the asset list.
func sampleIDs(assets []asset.Asset, n int) []string {
	var ids []string
	step := max(len(assets)/n, 1)
	for i := 0; i < len(assets) && len(ids) < n; i += step {
		ids = append(ids, assets[i].ID)
	}
	return ids
}

// namedQueryParam binds a named query's parameter to an id of the graph.
func namedQueryParam(name string, assets []asset.Asset, ids []string) string {
	want := map[string]string{"role_id": "iam_role", "repo_id": "github_repo", "account_id": "cloud_account", "dst_id": "iam_role"}[name]
	for _, a := range assets {
		if want != "" && a.Type == want {
			return a.ID
		}
	}
	switch name {
	case "threshold":
		return "50"
	case "name":
		return "log4j"
	}
	return ids[0]
}

// resultShape is the golden form of a truncated answer: the flag and the
// columns.
func resultShape(r explore.Result) map[string]any {
	return map[string]any{"truncated": r.Truncated, "columns": r.Columns}
}
