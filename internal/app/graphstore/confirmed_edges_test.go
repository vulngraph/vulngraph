package graphstore

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

func runsImage(src, dst string) asset.Edge {
	return asset.Edge{SrcID: src, SrcType: "ecs_service", DstID: dst, DstType: "container_image", EdgeType: "runs_image"}
}

func confirmedOf(edges []asset.Edge, src, dst string) string {
	for _, e := range edges {
		if e.SrcID == src && e.DstID == dst && e.EdgeType == "runs_image" {
			return e.Properties[graphschema.PropConfirmed]
		}
	}
	return "absent"
}

// An ECS service whose image set is incomplete keeps its earlier deployment's
// runs_image edge; the graph keeps it too, marked unconfirmed, and a blast walk
// neither counts through it nor calls either end's count complete.
func TestConfirmedEdgesMarkSupersededImages(t *testing.T) {
	assets := []asset.Asset{
		{ID: "svc-partial", Type: "ecs_service", Provider: "aws",
			Metadata: map[string]string{graphschema.RunningImageIDsKey: "img-new"}},
		{ID: "svc-full", Type: "ecs_service", Provider: "aws"},
		{ID: "img-new", Type: "container_image", Provider: "aws"},
		{ID: "img-old", Type: "container_image", Provider: "aws"},
	}
	edges := []asset.Edge{
		runsImage("svc-partial", "img-new"),
		runsImage("svc-partial", "img-old"),
		runsImage("svc-full", "img-new"),
	}

	markConfirmed(assets, edges)
	require.Len(t, edges, 3, "no edge is dropped")
	require.Equal(t, "true", confirmedOf(edges, "svc-partial", "img-new"))
	require.Equal(t, "false", confirmedOf(edges, "svc-partial", "img-old"))
	require.Equal(t, "true", confirmedOf(edges, "svc-full", "img-new"), "a complete set's edges are all confirmed")

	adj := buildBlastAdjacency(assets, edges, asset.TargetGates(assets))
	n, lowerBound, err := adj.measure(context.Background(), "svc-partial", 2)
	require.NoError(t, err)
	require.Equal(t, 1, n, "the superseded image adds no reach")
	require.Equal(t, graphschema.BlastUnconfirmedNote, lowerBound, "the unconfirmed edge reads as unknown, never as absent")
	require.True(t, adj.unconfirmed["img-old"], "both ends of an unconfirmed edge are a lower bound")

	n, lowerBound, err = adj.measure(context.Background(), "svc-full", 2)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Empty(t, lowerBound)

	svc := &Service{}
	svc.blastAdj.Store(adj)
	_, _, expandLower, ok := svc.TryBlastExpand([]string{"img-old"})
	require.True(t, ok)
	require.True(t, expandLower)

	// A walk that also holds an AWS identity names both floors: the identity
	// note used to hide the images the walk did not count.
	assets = append(assets, asset.Asset{ID: "task-role", Type: "iam_role", Provider: "aws"})
	edges = append(edges, asset.Edge{SrcID: "svc-partial", SrcType: "ecs_service", DstID: "task-role", DstType: "iam_role", EdgeType: "executes_as"})
	markConfirmed(assets, edges)
	_, lowerBound, err = buildBlastAdjacency(assets, edges, asset.TargetGates(assets)).measure(context.Background(), "svc-partial", 2)
	require.NoError(t, err)
	require.Equal(t, graphschema.BlastLowerBoundJoin(graphschema.BlastLowerBoundNote, graphschema.BlastUnconfirmedNote), lowerBound)
}

// Walking from the image: an image only an exposed service's earlier
// deployment links is neither reached nor not reached from the internet, and
// what its walk counts is a floor.
func TestSyncFromSources_SupersededImageIsUnknownFromTheImage(t *testing.T) {
	s, err := Open(128, 1, "")
	require.NoError(t, err)
	t.Cleanup(s.Close)
	assets := []asset.Asset{
		{ID: "svc", Type: "ecs_service", Provider: "aws", RiskScore: 50, Metadata: map[string]string{graphschema.RunningImageIDsKey: "img-new"}},
		{ID: "img-new", Type: "container_image", Provider: "aws", RiskScore: 50},
		{ID: "img-old", Type: "container_image", Provider: "aws", RiskScore: 50},
		{ID: "web", Type: "ec2_instance", Provider: "aws"},
	}
	exposure := pathEdge("svc", "ecs_service", InternetNodeID, "internet", "exposed_to_internet")
	edges := []asset.Edge{
		runsImage("svc", "img-new"), runsImage("svc", "img-old"), exposure,
		{SrcID: "web", SrcType: "ec2_instance", DstID: "img-old", DstType: "container_image", EdgeType: "holds_image"},
	}
	require.NoError(t, s.SyncFromSources(t.Context(), 0, stubAssets{assets}, stubEdges{edges}, stubSignals{}))

	n, lowerBound, err := s.BlastRadiusMeasure(t.Context(), "svc", 2)
	require.NoError(t, err)
	require.Equal(t, 1, n, "the earlier deployment's image is not reached as running")
	require.Equal(t, graphschema.BlastUnconfirmedNote, lowerBound)

	newSig, err := s.NodeSignals(t.Context(), "img-new")
	require.NoError(t, err)
	require.Equal(t, 0, newSig.InternetHops, "the re-read image inherits the service's exposure")
	oldSig, err := s.NodeSignals(t.Context(), "img-old")
	require.NoError(t, err)
	require.Equal(t, ReachUnknown, oldSig.InternetHops, "reached only over an unconfirmed edge: unknown, never none")
	require.Equal(t, reachWhyUnconfirmed, oldSig.ReachUnknownReason)

	_, lowerBound, err = s.adjMeasure(t.Context(), "img-old")
	require.NoError(t, err)
	require.Equal(t, graphschema.BlastUnconfirmedNote, lowerBound, "the image's own walk is a floor")

	res, err := s.RunCypher(t.Context(), "MATCH (w:Asset)-[r:RunsImageAsset]->(i:Asset) WHERE r.confirmed = 'false' RETURN i.id AS id", 10, 10)
	require.NoError(t, err)
	require.Len(t, res.Rows, 1, "the edge stays loaded, marked unconfirmed")
	require.Equal(t, "img-old", res.Rows[0]["id"])
	require.Contains(t, explore.UnconfirmedRunsNote(t.Context(), s), "1 runs_image edges are unconfirmed",
		"the warning's count query runs on the engine")
}

// adjMeasure walks the retained adjacency from id at depth 2.
func (s *Service) adjMeasure(ctx context.Context, id string) (int, string, error) {
	return s.blastAdj.Load().measure(ctx, id, 2)
}

// The supply-chain queries return an image an exposed service links only by
// an unconfirmed edge, marked running unknown, and the re-read one unmarked.
func TestSupplyChainQueriesMarkUnconfirmedImagesRunningUnknown(t *testing.T) {
	ctx := t.Context()
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	const pkg = "pkg:npm/sample@1"
	assets := []asset.Asset{
		{ID: pkg, Type: "package"},
		{ID: "ecs", Name: "ecs", Type: "ecs_service", Provider: "aws", RiskScore: 80, Metadata: map[string]string{graphschema.RunningImageIDsKey: "img-new"}},
		{ID: "img-new", Name: "img-new", Type: "container_image", Provider: "aws", RiskScore: 80},
		{ID: "img-old", Name: "img-old", Type: "container_image", Provider: "aws", RiskScore: 80},
	}
	edges := []asset.Edge{
		pathEdge("ecs", "ecs_service", InternetNodeID, "internet", "exposed_to_internet"),
		runsImage("ecs", "img-new"), runsImage("ecs", "img-old"),
		pathEdge("img-new", "container_image", pkg, "package", "runs_package"),
		pathEdge("img-old", "container_image", pkg, "package", "runs_package"),
	}
	inv := fixtureInventory{assets: slices.Clone(assets), edges: slices.Clone(edges)}
	svc.WithPackageInventory(inv, inv)
	require.NoError(t, svc.SyncFromSources(ctx, 0, stubAssets{assets}, stubEdges{edges}, stubSignals{map[string]NodeSignals{pkg: {HasKEV: true}}}))
	for _, name := range []string{"supply_chain_exposure", "kev_packages_on_exposed_assets"} {
		t.Run(name, func(t *testing.T) {
			result, err := svc.RunNamedQuery(ctx, name, nil)
			require.NoError(t, err)
			unknown := map[string]bool{}
			for _, n := range result.Nodes {
				unknown[n.ID] = n.RunningUnknown
			}
			require.Contains(t, unknown, "img-new")
			require.Contains(t, unknown, "img-old", "an image that may run is never dropped")
			require.False(t, unknown["img-new"])
			require.True(t, unknown["img-old"])
		})
	}
}

// A source turning unconfirmed changes no node column and may change no loaded
// edge, yet changes the blast adjacency: the Topo digest must move.
func TestLoadDigestCoversUnconfirmedSources(t *testing.T) {
	complete := []asset.Asset{{ID: "svc", Type: "ecs_service", Provider: "aws"}}
	partial := []asset.Asset{{ID: "svc", Type: "ecs_service", Provider: "aws",
		Metadata: map[string]string{graphschema.RunningImageIDsKey: ""}}}
	a, err := computeLoadDigest(complete, nil, reachOverlay{}, nil, true)
	require.NoError(t, err)
	b, err := computeLoadDigest(partial, nil, reachOverlay{}, nil, true)
	require.NoError(t, err)
	require.NotEqual(t, a.Topo, b.Topo)
}

func TestSyncProjectionKeepsConfirmedByKeys(t *testing.T) {
	for _, e := range graphschema.EdgeTypes {
		if e.ConfirmedBy != "" {
			require.Contains(t, SyncProjection().MetadataKeys, e.ConfirmedBy,
				"%s's ConfirmedBy key must be projected, or every source reads as complete", e.Type)
		}
	}
}

// The engine's own blast hop never follows an unconfirmed edge either.
func TestBlastHopQueriesSkipUnconfirmedEdges(t *testing.T) {
	for _, rel := range graphschema.ConfirmedRels() {
		found := false
		for _, q := range blastHopQueries {
			if hopRels(q)[rel] {
				found = true
				require.Contains(t, q, "coalesce(r.confirmed, '') <> 'false'", "%s hop: %s", rel, q)
			}
		}
		require.True(t, found, "%s is walked by some hop", rel)
	}
}

// hopRels are the rel tables a hop query's [r:A|B] names.
func hopRels(q string) map[string]bool {
	start := strings.Index(q, "[r:")
	end := strings.Index(q, "]")
	out := map[string]bool{}
	if start < 0 || end < start {
		return out
	}
	for _, rel := range strings.Split(q[start+3:end], "|") {
		out[rel] = true
	}
	return out
}
