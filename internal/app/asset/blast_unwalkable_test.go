package asset

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A seed the graph cannot walk out of has an unmeasured blast radius, never a
// measured zero; a walkable seed with no neighbour is a real zero.
func TestBlastRadius_UnwalkableSeedIsUnmeasured(t *testing.T) {
	cases := []struct {
		seedType  string
		unwalked  bool
		reasonHas string
	}{
		{"package", true, "Package"},
		{"elastic_ip", true, "Elastic IP"},
		{"subnet", true, "Subnet"},
		{"ec2_instance", false, ""},
		{"iam_role", false, ""},
	}
	for _, c := range cases {
		t.Run(c.seedType, func(t *testing.T) {
			repo := newFakeRepo()
			repo.assets["seed"] = Asset{ID: "seed", Type: c.seedType}
			svc := NewService(repo)

			br, err := svc.BlastRadius(t.Context(), "seed", 2)
			counts, accErr := svc.BlastRadiusAccounts(t.Context(), "seed", 2)
			if !c.unwalked {
				require.NoError(t, err)
				require.NoError(t, accErr)
				assert.Len(t, br.Assets, 1)
				assert.Zero(t, counts.Total)
				return
			}
			require.ErrorIs(t, err, ErrBlastUnwalkable)
			require.ErrorIs(t, accErr, ErrBlastUnwalkable)
			reason := BlastUnwalkableReason(err)
			assert.Contains(t, reason, c.seedType)
			assert.Contains(t, reason, c.reasonHas)
			assert.Contains(t, reason, "unmeasured")
			// The seed is still returned: it carries the provenance.
			require.Len(t, br.Assets, 1)
			assert.Equal(t, "seed", br.Assets[0].ID)
		})
	}
}

// Structural walks (the graph view) are not gated: only the attacker-direction
// blast radius claims a reach.
func TestBlastRadiusDir_StructuralWalkOfUnwalkableSeedRuns(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["pkg"] = Asset{ID: "pkg", Type: "package"}
	repo.assets["img"] = Asset{ID: "img", Type: "container_image"}
	repo.link("img", "pkg", "runs_package")
	br, err := NewService(repo).BlastRadiusDir(t.Context(), "pkg", 2, DirIn)
	require.NoError(t, err)
	assert.Len(t, br.Assets, 2)
}

// Sentinel nodes (the wildcard secret, a data class, the internet) are
// concepts, not assets: they are listed apart and never counted.
func TestBlastRadius_SentinelsAreNotCounted(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["role"] = Asset{ID: "role", Type: "iam_role", AccountID: "a"}
	repo.assets["bucket"] = Asset{ID: "bucket", Type: "s3_bucket", AccountID: "a"}
	repo.edges["role"] = []Edge{
		{SrcID: "role", SrcType: "iam_role", DstID: "secret:*", DstType: "secret_wildcard", EdgeType: "accesses_secret"},
		{SrcID: "role", SrcType: "iam_role", DstID: "bucket", DstType: "s3_bucket", EdgeType: "accesses"},
	}
	repo.edges["bucket"] = []Edge{
		{SrcID: "bucket", SrcType: "s3_bucket", DstID: "dataclass:credentials", DstType: "data_class", EdgeType: "contains_data"},
	}
	svc := NewService(repo)
	br, err := svc.BlastRadius(t.Context(), "role", 2)
	require.NoError(t, err)
	ids := make([]string, 0, len(br.Assets))
	for _, a := range br.Assets {
		ids = append(ids, a.ID)
	}
	assert.ElementsMatch(t, []string{"role", "bucket"}, ids)
	sentinels := make([]string, 0, len(br.Sentinels))
	for _, a := range br.Sentinels {
		sentinels = append(sentinels, a.ID)
	}
	assert.ElementsMatch(t, []string{"secret:*", "dataclass:credentials"}, sentinels)

	counts, err := svc.BlastRadiusAccounts(t.Context(), "role", 2)
	require.NoError(t, err)
	assert.Equal(t, 1, counts.Total, "the account summary counts what the full walk counts")
}
