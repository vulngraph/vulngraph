package respond

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// sentinelOnlyBlast is a walkable role whose walk reached only secret:*.
type sentinelOnlyBlast struct{}

func (sentinelOnlyBlast) BlastRadius(_ context.Context, seedID string, _ int) (asset.BlastRadius, error) {
	return asset.BlastRadius{
		SeedID:    seedID,
		Assets:    []asset.Asset{{ID: seedID, Type: "iam_role"}},
		Sentinels: []asset.Asset{{ID: "secret:*", Type: "secret_wildcard"}},
	}, fmt.Errorf("BlastRadius: %w", asset.BlastOnlySentinels("iam_role"))
}

func (sentinelOnlyBlast) ResolveID(_ context.Context, id string) (string, error) { return id, nil }

// nameKeyedSentinelBlast misses on a name-keyed resource id and answers the
// resolved ARN as a role reaching only sentinels.
type nameKeyedSentinelBlast struct{ sentinelOnlyBlast }

func (b nameKeyedSentinelBlast) BlastRadius(ctx context.Context, seedID string, depth int) (asset.BlastRadius, error) {
	if seedID != "arn:aws:iam::1:role/r" {
		return asset.BlastRadius{}, fmt.Errorf("BlastRadius: seed: %w", asset.ErrNotFound)
	}
	return b.sentinelOnlyBlast.BlastRadius(ctx, seedID, depth)
}

func (nameKeyedSentinelBlast) ResolveID(context.Context, string) (string, error) {
	return "arn:aws:iam::1:role/r", nil
}

// The resolved-ID walk carries its reason too.
func TestBlastRadiusFor_ResolvedSeedCarriesItsReason(t *testing.T) {
	br, known := NewReadService(nameKeyedSentinelBlast{}, nil, nil).blastRadiusFor(context.Background(), "r")
	require.False(t, known)
	assert.Equal(t, "arn:aws:iam::1:role/r", br.SeedID)
	assert.Contains(t, br.UnmeasuredReason, "connects only to placeholders")
}

// The walk error's reason travels through blastRadiusFor: a walkable seed that
// reached only sentinels is unmeasured with that reason, not one rebuilt from
// its (walkable) type, which would be empty.
func TestBlastRadiusFor_SentinelOnlyWalkCarriesItsReason(t *testing.T) {
	svc := NewReadService(sentinelOnlyBlast{}, nil, nil)
	br, known := svc.blastRadiusFor(context.Background(), "role-1")
	require.False(t, known)
	assert.Contains(t, summarizeBlast(br, known, reachRisk{}).UnmeasuredReason, "connects only to placeholders")

	pack, err := svc.Context(context.Background(), finding.Finding{ID: "f", ResourceID: "role-1", ResourceType: "iam_role"})
	require.NoError(t, err)
	assert.False(t, pack.Blast.Known)
	assert.Contains(t, pack.Blast.UnmeasuredReason, "connects only to placeholders")
}
