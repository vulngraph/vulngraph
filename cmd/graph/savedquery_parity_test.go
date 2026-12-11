package main

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/cypher"
	"github.com/vulngraph/vulngraph/internal/cypher/corpus"
	"github.com/vulngraph/vulngraph/internal/testutil/graphparity"
)

// The saved-query and in-process half of ADR 101's harness: the detection
// keys savedQueryCypherAdapter derives, and the graph answers cmd/graph's
// adapters serve (propagated scores, internet hops, blast radius), must be
// byte-identical whichever engine answers, so a scheduled detection does not
// re-fire on the switch.

type paritySignals map[string]graphstore.NodeSignals

func (s paritySignals) SignalsByResource(context.Context) (map[string]graphstore.NodeSignals, error) {
	return s, nil
}

// parityServicePair syncs the seeded synthetic graph into a Ladybug and a
// native Service.
func parityServicePair(t *testing.T) ([]*graphstore.Service, []asset.Asset) {
	t.Helper()
	assets, edges, sigs := graphparity.SyntheticGraph(7, 40, 60)
	ns := paritySignals{}
	for id, s := range sigs {
		ns[id] = graphstore.NodeSignals{HasKEV: s.HasKEV, Exploitable: s.Exploitable, MaxScore: s.MaxScore, PrivescCount: s.PrivescCount}
	}
	var svcs []*graphstore.Service
	for _, open := range []func(string, int, int, int, string) (*graphstore.Service, error){graphstore.Open, graphstore.OpenNative} {
		svc, err := open("", 256, 0, 0, "")
		require.NoError(t, err)
		t.Cleanup(svc.Close)
		// Each sync gets its own copy: it filters its input in place.
		require.NoError(t, svc.SyncFromSources(t.Context(), 1, equivAssets{slices.Clone(assets)}, equivEdges{slices.Clone(edges)}, ns))
		svcs = append(svcs, svc)
	}
	return svcs, assets
}

var corpusParam = regexp.MustCompile(`\$(\w+)`)

// TestSavedQueryDetectionKeys_EngineParity runs every corpus query through
// the saved-query adapter on both engines and requires the node ids, edge
// keys and row encodings hashResult hashes to be byte-identical. A query
// with a final SKIP or LIMIT runs without them, since which rows a LIMIT
// keeps is the plan's choice; one with a LIMIT inside WITH, or a result the
// budget truncated, is skipped.
func TestSavedQueryDetectionKeys_EngineParity(t *testing.T) {
	svcs, assets := parityServicePair(t)
	entries, err := corpus.ReadFiles("../../internal/cypher/testdata/corpus/*.cypher", "../../internal/cypher/testdata/corpus/saved/*.cypher")
	require.NoError(t, err)
	seed := assets[3].ID
	compared, cut := 0, 0
	var collectOrder []string
	for _, e := range entries {
		q, ok := unlimitedQuery(corpusParam.ReplaceAllString(e.Query, "'"+seed+"'"))
		if !ok {
			cut++
			continue
		}
		var got [2]any
		var errs [2]error
		var full [2]bool
		for i, svc := range svcs {
			res, err := savedQueryCypherAdapter{runner: svc}.RunForSavedQuery(context.Background(), q)
			errs[i] = err
			full[i] = err == nil && !res.Truncated
			slices.Sort(res.NodeIDs)
			slices.Sort(res.EdgeKeys)
			slices.Sort(res.Rows)
			got[i] = []any{res.NodeIDs, res.EdgeKeys, res.Rows}
		}
		require.Equal(t, errs[0] == nil, errs[1] == nil, "%s: %v vs %v", e.ID, errs[0], errs[1])
		if !full[0] || !full[1] {
			cut++
			continue
		}
		compared++
		a, _ := json.Marshal(got[0])
		b, _ := json.Marshal(got[1])
		if string(a) != string(b) && orderFree(got[0]) == orderFree(got[1]) {
			// The known gap: see TestSavedQueryDetectionKeys_CollectOrderGap.
			collectOrder = append(collectOrder, e.ID)
			continue
		}
		if string(a) != string(b) {
			t.Errorf("%s: detection keys differ\n%s\n  only ladybug: %v\n  only native:  %v", e.ID, q, onlyIn(got[0], got[1]), onlyIn(got[1], got[0]))
		}
	}
	t.Logf("detection keys: %d corpus queries compared, %d cut by a LIMIT or budget, %d differing only in a scalar list's order: %v",
		compared, cut, len(collectOrder), collectOrder)
	require.Greater(t, compared, 100)
}

// unlimitedQuery is q without its final SKIP and LIMIT; ok is false for a
// query with a SKIP or LIMIT inside WITH, or one that does not parse.
func unlimitedQuery(q string) (string, bool) {
	ast, err := cypher.Parse(q)
	if err != nil {
		return q, true
	}
	cs := ast.Head.Clauses
	for _, c := range cs[:len(cs)-1] {
		if w, isWith := c.(*cypher.With); isWith && (w.Projection.Skip != nil || w.Projection.Limit != nil) {
			return "", false
		}
	}
	ret := cs[len(cs)-1].(*cypher.Return).Projection
	if ret.Skip == nil && ret.Limit == nil || len(ast.Unions) > 0 {
		return q, true
	}
	ret.Skip, ret.Limit = nil, nil
	return ast.String(), true
}

// TestGraphAnswers_EngineParity: PropagatedRiskScores, InternetHops and the
// retained-adjacency blast radius agree for every asset.
func TestGraphAnswers_EngineParity(t *testing.T) {
	svcs, assets := parityServicePair(t)
	ids := make([]string, 0, len(assets))
	for _, a := range assets {
		ids = append(ids, a.ID)
	}
	ids = append(ids, "nope", graphparity.InternetNodeID)
	var answers [2]map[string]any
	for i, svc := range svcs {
		ans := map[string]any{}
		scores, err := (&ladybugRiskScores{tiers: []explore.Repo{svc}}).PropagatedRiskScores(t.Context(), ids)
		require.NoError(t, err)
		ans["PropagatedRiskScores"] = scores
		hops := &ladybugGraphCtx{graph: svc}
		blast := &ladybugBlastProvider{graph: svc}
		for _, id := range ids {
			h, ok, err := hops.InternetHops(t.Context(), id)
			ans["InternetHops "+id] = []any{h, ok, err}
			// A seed outside the retained adjacency falls back to ClickHouse,
			// which this test has none of.
			if _, loaded := svc.BlastSeed(id); !loaded {
				continue
			}
			for depth := 1; depth <= 3; depth++ {
				br, err := blast.BlastRadius(t.Context(), id, depth)
				if err != nil {
					ans[fmt.Sprintf("BlastRadius %s %d", id, depth)] = err.Error()
					continue
				}
				slices.SortFunc(br.Assets, func(a, b asset.Asset) int { return compareStrings(a.ID, b.ID) })
				slices.SortFunc(br.Edges, func(a, b asset.Edge) int {
					return compareStrings(a.SrcID+"|"+a.EdgeType+"|"+a.DstID, b.SrcID+"|"+b.EdgeType+"|"+b.DstID)
				})
				ans[fmt.Sprintf("BlastRadius %s %d", id, depth)] = br
			}
		}
		answers[i] = ans
	}
	for k, v := range answers[0] {
		a, _ := json.Marshal(v)
		b, _ := json.Marshal(answers[1][k])
		assert.Equal(t, string(a), string(b), k)
	}
}

func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// onlyIn lists the keys of a that b lacks.
func onlyIn(a, b any) []string {
	have := map[string]bool{}
	for _, part := range b.([]any) {
		for _, k := range part.([]string) {
			have[k] = true
		}
	}
	var out []string
	for _, part := range a.([]any) {
		for _, k := range part.([]string) {
			if !have[k] {
				out = append(out, k)
			}
		}
	}
	return out
}

// orderFree renders keys with every list inside a row sorted.
func orderFree(keys any) string {
	parts := keys.([]any)
	rows := make([]string, 0, len(parts[2].([]string)))
	for _, r := range parts[2].([]string) {
		var v any
		if json.Unmarshal([]byte(r), &v) != nil {
			rows = append(rows, r)
			continue
		}
		b, _ := json.Marshal(sortLists(v))
		rows = append(rows, string(b))
	}
	slices.Sort(rows)
	b, _ := json.Marshal([]any{parts[0], parts[1], rows})
	return string(b)
}

func sortLists(v any) any {
	switch t := v.(type) {
	case []any:
		for i := range t {
			t[i] = sortLists(t[i])
		}
		slices.SortFunc(t, func(a, b any) int {
			x, _ := json.Marshal(a)
			y, _ := json.Marshal(b)
			return compareStrings(string(x), string(y))
		})
	case map[string]any:
		for k := range t {
			t[k] = sortLists(t[k])
		}
	}
	return v
}

// TestSavedQueryDetectionKeys_CollectOrderGap pins the one detection-key
// divergence the harness found: savedQueryCypherAdapter sorts collected
// entities but keeps a collect() of scalars in the order the engine built it,
// which is hash-table order on Ladybug and input order on the native engine.
// A saved query like this one would alert once on the switch. Closing it
// means sorting scalar collect() lists in stableValue (one more re-fire, then
// stable on either engine) or the native engine reproducing Ladybug's order;
// it is the maintainer's call. When it is closed, delete this test.
func TestSavedQueryDetectionKeys_CollectOrderGap(t *testing.T) {
	svcs, _ := parityServicePair(t)
	const q = "MATCH (h:Asset)-[:MemberOf]->(:`Group`)-[:MemberOfGroup]->(:`Group`)-[:AssignedTo]->(:PermissionSet)-[:GrantsAdmin]->(acct:CloudAccount) " +
		"RETURN h.name AS person, collect(DISTINCT acct.name) AS accounts"
	var got [2]any
	for i, svc := range svcs {
		res, err := savedQueryCypherAdapter{runner: svc}.RunForSavedQuery(t.Context(), q)
		require.NoError(t, err)
		slices.Sort(res.Rows)
		got[i] = []any{[]string{}, []string{}, res.Rows}
	}
	a, _ := json.Marshal(got[0])
	b, _ := json.Marshal(got[1])
	require.NotEqual(t, string(a), string(b), "the gap is closed: delete this test")
	require.Equal(t, orderFree(got[0]), orderFree(got[1]), "the keys now differ in more than a list's order")
}
