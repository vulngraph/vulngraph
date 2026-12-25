package asset

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// "Reached by" on an internet-exposed Lambda and on an RDS behind ingress
// security groups read "Isolated — nothing can reach this asset": the walk
// followed stored incoming edges, and both exposed_to_internet and
// sg_allows_from are stored pointing away from the asset they lead onto. The
// reached-by walk is the attack walk backwards, so the internet and the
// admitted security groups reach them, and a role that assumes into a role
// the seed executes as is found two hops out.
func TestBlastRadius_ReachedByWalksTheAttackBackwards(t *testing.T) {
	repo := newFakeRepo()
	for _, id := range []string{"fn", "fn-role", "deployer", "db", "app-sg", "app"} {
		repo.addAsset(id)
	}
	repo.assets["internet"] = Asset{ID: "internet", Type: "internet"}
	repo.edges["fn"] = append(repo.edges["fn"], Edge{SrcID: "fn", DstID: "internet", DstType: "internet", EdgeType: "exposed_to_internet",
		Properties: map[string]string{EdgePropPublicAccess: PublicAccessConfirmed}})
	repo.link("fn", "fn-role", "executes_as")
	repo.link("deployer", "fn-role", "can_assume")
	repo.link("db", "app-sg", "sg_allows_from")
	repo.link("app", "app-sg", "connected_via_sg")
	svc := NewService(repo)

	fn, err := svc.BlastRadiusDir(context.Background(), "fn", 2, DirReachedBy)
	require.NoError(t, err)
	require.Equal(t, []string{"internet"}, sentinelIDs(fn), "the internet reaches an exposed function")
	require.ElementsMatch(t, []string{"fn"}, assetIDs(fn), "what the function runs as does not reach it")

	role, err := svc.BlastRadiusDir(context.Background(), "fn-role", 2, DirReachedBy)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"fn-role", "fn", "deployer"}, assetIDs(role), "who runs as it and who assumes it")

	db, err := svc.BlastRadiusDir(context.Background(), "db", 2, DirReachedBy)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"db", "app-sg", "app"}, assetIDs(db), "the security group an ingress rule admits, and its members")

	structural, err := svc.BlastRadiusDir(context.Background(), "db", 2, DirIn)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"db"}, assetIDs(structural), "the stored incoming edges alone miss them")
}

// An exposure edge the collector observed closed is not the internet reaching
// the asset.
func TestBlastRadius_ReachedByIgnoresAClosedExposure(t *testing.T) {
	repo := newFakeRepo()
	repo.addAsset("fn")
	repo.assets["internet"] = Asset{ID: "internet", Type: "internet"}
	repo.edges["fn"] = append(repo.edges["fn"], Edge{SrcID: "fn", DstID: "internet", DstType: "internet", EdgeType: "exposed_to_internet",
		Properties: map[string]string{EdgePropPublicAccess: PublicAccessNone}})
	br, err := NewService(repo).BlastRadiusDir(context.Background(), "fn", 2, DirReachedBy)
	require.NoError(t, err)
	require.Empty(t, br.Sentinels)
}

// An S3 bucket's reached-by walk found no one and read lower_bound false, so
// the page said "Isolated" while any role granted s3:* on it reaches it with
// no edge. What reaches any asset is a floor, each with why: no provider's
// inbound access is modelled in full.
func TestBlastRadius_ReachedByACloudResourceIsAFloor(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["bucket"] = Asset{ID: "bucket", Type: "s3_bucket", Provider: ProviderAWS}
	repo.assets["repo"] = Asset{ID: "repo", Type: "github_repo", Provider: ProviderGitHub}
	svc := NewService(repo)

	br, err := svc.BlastRadiusDir(context.Background(), "bucket", 2, DirReachedBy)
	require.NoError(t, err)
	require.Len(t, br.Assets, 1)
	require.Equal(t, ReachedByCloudIAMNote, br.LowerBound)

	out, err := svc.BlastRadiusDir(context.Background(), "bucket", 2, DirIn)
	require.NoError(t, err)
	require.Equal(t, graphschema.BlastInwardNote, out.LowerBound,
		"the structural inward walk keeps its own floor note, not the reached-by one")

	gh, err := svc.BlastRadiusDir(context.Background(), "repo", 2, DirReachedBy)
	require.NoError(t, err)
	require.Equal(t, ReachedByGitHubNote, gh.LowerBound, "collaborators reach a repository with no edge")
	for p, want := range map[Provider]string{ProviderKubernetes: ReachedByKubernetesNote, "": ReachedByUnmodelledNote, ProviderCloudflare: ReachedByUnmodelledNote} {
		require.Equal(t, want, ReachedByLowerBound(Asset{Provider: p}), string(p))
	}
	require.Equal(t, DirReachedBy, ParseDirection("reached_by"))
}

// "Both" on a cluster whose only edge is its exposure listed every other
// internet-exposed asset in the estate as connected: the walk expanded
// through the internet node. A sentinel is reported, never expanded.
func TestBlastRadius_WalkNeverExpandsThroughASentinel(t *testing.T) {
	repo := newFakeRepo()
	for _, id := range []string{"cluster", "other-lb", "other-fn"} {
		repo.addAsset(id)
		repo.edges[id] = append(repo.edges[id], Edge{SrcID: id, DstID: "internet", DstType: "internet", EdgeType: "exposed_to_internet",
			Properties: map[string]string{EdgePropPublicAccess: PublicAccessConfirmed}})
	}
	repo.assets["internet"] = Asset{ID: "internet", Type: "internet"}
	svc := NewService(repo)
	for _, dir := range []Direction{DirBoth, DirReachedBy} {
		br, err := svc.BlastRadiusDir(context.Background(), "cluster", 2, dir)
		require.NoError(t, err, dir)
		require.Equal(t, []string{"internet"}, sentinelIDs(br), dir)
		require.Equal(t, []string{"cluster"}, assetIDs(br), "%s: other exposed assets are not connected through the internet", dir)
		for _, e := range br.Edges {
			require.Equal(t, "cluster", e.SrcID, "%s: no edge of another exposed asset is served", dir)
		}
	}
}

func sentinelIDs(br BlastRadius) []string {
	var out []string
	for _, a := range br.Sentinels {
		out = append(out, a.ID)
	}
	return out
}
