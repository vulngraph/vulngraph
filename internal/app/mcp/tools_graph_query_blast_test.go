package mcp

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// blastFixture is an EC2 instance that runs as a role reading one secret, and
// is internet-exposed beside fifty load balancers that share the internet node.
type blastFixture struct {
	out map[string][]explore.Edge // by src and by dst: Neighbors walks both ways
}

func newBlastFixture() blastFixture {
	f := blastFixture{out: map[string][]explore.Edge{}}
	add := func(src, typ, dst string) {
		e := explore.Edge{SrcID: src, EdgeType: typ, DstID: dst}
		f.out[src] = append(f.out[src], e)
		f.out[dst] = append(f.out[dst], e)
	}
	add("i-1", "exposed_to_internet", "internet")
	add("i-1", "has_role", "role-1")
	add("role-1", "accesses_secret", "sec-1")
	for i := range 50 {
		add("lb-"+strconv.Itoa(i), "exposed_to_internet", "internet")
	}
	return f
}

func (f blastFixture) MatchSeed(_ context.Context, m explore.NodeMatch, _ int) ([]explore.Node, error) {
	out := make([]explore.Node, 0, len(m.IDs))
	for _, id := range m.IDs {
		out = append(out, f.node(id))
	}
	return out, nil
}

func (f blastFixture) Neighbors(_ context.Context, ids, _ []string, _ explore.Direction) ([]explore.Edge, []explore.Node, bool, error) {
	var edges []explore.Edge
	var nodes []explore.Node
	for _, id := range ids {
		for _, e := range f.out[id] {
			edges = append(edges, e)
			nodes = append(nodes, f.node(e.SrcID), f.node(e.DstID))
		}
	}
	return edges, nodes, false, nil
}

func (blastFixture) node(id string) explore.Node {
	if id == "internet" {
		return explore.Node{ID: id, Type: "internet"}
	}
	return explore.Node{ID: id, Type: "asset"}
}

// auditSpec is what the translator produced for "what is the blast radius of
// i-1": a two-way, three-hop walk over every edge type.
type auditSpec struct{}

func (auditSpec) Translate(context.Context, string) (explore.GraphQuerySpec, error) {
	return explore.GraphQuerySpec{
		Seed:     explore.NodeMatch{IDs: []string{"i-1"}},
		Traverse: []explore.Traverse{{Direction: explore.DirectionBoth, MaxHops: 3}},
	}, nil
}

// fixtureAssets is the blast walk over the fixture: the attacker moves from
// the instance to its role and the secret the role reads, never into the
// internet node.
type fixtureAssets struct{ fakeAssets }

func (fixtureAssets) BlastRadius(_ context.Context, id string, _ int) (asset.BlastRadius, error) {
	return asset.BlastRadius{SeedID: id, MaxDepth: 2, Assets: []asset.Asset{{ID: id}, {ID: "role-1"}, {ID: "sec-1"}},
		Edges: []asset.Edge{{SrcID: id, DstID: "role-1", EdgeType: "has_role"}, {SrcID: "role-1", DstID: "sec-1", EdgeType: "accesses_secret"}}}, nil
}

// graph_query answered a blast-radius question with a spec walk that went
// through the shared internet node and reported 185 assets for an instance
// get_asset_context gave 4. It now runs get_asset_context's walk.
func TestGraphQuery_BlastRadiusIsTheBlastWalk(t *testing.T) {
	ctx := viewerCtx()
	graph := explore.NewService(newBlastFixture(), explore.WithTranslator(auditSpec{}))
	h := NewHandler(fixtureAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, graph, noopCypher{}, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})

	answer := fencedBody(t, callTool(t, ctx, h, "graph_query", map[string]any{"question": "What is the blast radius of i-1?"}))
	assetCtx := fencedBody(t, callTool(t, ctx, h, "get_asset_context", map[string]any{"asset_id": "i-1"}))

	require.Equal(t, pathBlast, answer["translation_path"])
	blast := answer["blast"].(map[string]any)
	require.Equal(t, true, blast["blast_radius_known"])
	require.Equal(t, assetCtx["blast_radius"], blast["blast_radius"])
	require.Equal(t, assetCtx["blast_radius_depth"], blast["blast_radius_depth"])
	require.EqualValues(t, 2, blast["blast_radius"])
	require.Len(t, answer["nodes"], 3, "the seed and what it reaches")
	require.Len(t, answer["edges"], 2)

	// The spec the translator wrote, run as a traversal, still stops at the
	// internet node rather than walking into the fifty load balancers.
	spec, err := auditSpec{}.Translate(ctx, "")
	require.NoError(t, err)
	res, err := graph.Run(ctx, spec)
	require.NoError(t, err)
	require.Len(t, res.Nodes, 4, "i-1, internet, role-1, sec-1")
}

// A blast-radius question the walk cannot answer says so rather than
// returning an empty radius.
func TestGraphQuery_BlastRadiusUnmeasuredIsNotEmpty(t *testing.T) {
	graph := explore.NewService(newBlastFixture(), explore.WithTranslator(auditSpec{}))
	h := NewHandler(fakeAssets{blastErr: errors.New("clickhouse down")}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, graph, noopCypher{}, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	answer := fencedBody(t, callTool(t, viewerCtx(), h, "graph_query", map[string]any{"question": "blast radius of i-1"}))
	require.Equal(t, pathBlast, answer["translation_path"])
	require.Equal(t, false, answer["blast"].(map[string]any)["blast_radius_known"])
	require.NotContains(t, answer["blast"], "blast_radius", "no count stands in for an unmeasured radius")
	require.Len(t, answer["warnings"], 1)
}

// relationshipGraph translates every question to a type seed with a
// relationship traversal, as "which IAM roles can escalate to another role"
// was.
type relationshipGraph struct{ pathGraph }

func (relationshipGraph) Translate(context.Context, string) (explore.GraphQuerySpec, error) {
	return explore.GraphQuerySpec{
		Seed:     explore.NodeMatch{Types: []string{"iam_role"}},
		Traverse: []explore.Traverse{{EdgeTypes: []string{"CanEscalateTo"}, Direction: explore.DirectionOut, MaxHops: 1}},
	}, nil
}

// A type-seeded relationship spec returned every role beside three edges. It
// goes to Cypher, which returns only the roles in the relationship; with no
// Cypher runner the spec answer warns that it lists every seed.
func TestGraphQuery_RelationshipQuestionLeavesTheSpecPath(t *testing.T) {
	const q = "which IAM roles can escalate to another role?"
	g := relationshipGraph{pathGraph{cypher: "MATCH (a:IamRole)-[r:CanEscalateTo]->(b:IamRole) RETURN a, r, b"}}
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, g, noopCypher{}, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{})
	out := fencedBody(t, callTool(t, viewerCtx(), h, "graph_query", map[string]any{"question": q}))
	require.Equal(t, pathCypher, out["translation_path"])
	require.Equal(t, relationshipSkipped, out["spec_skipped"])

	noCypher := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, g, nil, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithAssetSummary(typeSummary{})
	out = fencedBody(t, callTool(t, viewerCtx(), noCypher, "graph_query", map[string]any{"question": q}))
	require.Equal(t, pathSpec, out["translation_path"])
	require.Len(t, out["warnings"], 1)
	require.Contains(t, out["warnings"].([]any)[0], "every asset of the type")
}

// A blast-radius question the translator did not seed with one id runs as a
// spec, and says the spec is not the blast walk.
func TestGraphQuery_BlastRadiusWithoutOneSeedWarns(t *testing.T) {
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, pathGraph{}, noopCypher{}, nil, &fakeSuppress{}, nil, nil, nil).
		WithLimits(unlimited{}, unlimited{}).WithAssetSummary(typeSummary{})
	out := fencedBody(t, callTool(t, viewerCtx(), h, "graph_query", map[string]any{"question": "blast radius of my ec2 instances"}))
	require.Equal(t, pathSpec, out["translation_path"])
	require.Len(t, out["warnings"], 1)
	require.Contains(t, out["warnings"].([]any)[0], "get_asset_context")
}
