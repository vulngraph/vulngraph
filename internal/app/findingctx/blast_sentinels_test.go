package findingctx

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// sentinelOnlyBlast answers like asset.Service for a walkable role whose walk
// reached only the wildcard secret.
type sentinelOnlyBlast struct{}

func (sentinelOnlyBlast) BlastRadius(_ context.Context, seedID string, _ int) (asset.BlastRadius, error) {
	br := asset.BlastRadius{
		SeedID:    seedID,
		Assets:    []asset.Asset{{ID: seedID, Type: "iam_role"}},
		Sentinels: []asset.Asset{{ID: "secret:*", Type: "secret_wildcard"}},
	}
	return br, fmt.Errorf("BlastRadius: %w", asset.BlastOnlySentinels("iam_role"))
}

func (sentinelOnlyBlast) ResolveID(_ context.Context, id string) (string, error) { return id, nil }

// A recorded "blast radius 0" for a role that reaches only sentinels was never
// a measurement: the live walk's reason withdraws it and the page says why.
func TestContext_SentinelOnlyWalkWithdrawsARecordedZero(t *testing.T) {
	f := finding.Finding{ID: "f1", ResourceID: "role-1", ResourceType: "iam_role"}
	entry := reasoncache.Entry{ActionClass: "remediate", BlastRadius: 0, BlastRadiusKnown: true}
	s := NewService(fakeFindings{f: f}, respond.NewReadService(sentinelOnlyBlast{}, nil, nil), fakeReason{entry: entry}, fakeFactors{})
	fc, err := s.Context(t.Context(), f.ID)
	require.NoError(t, err)
	assert.False(t, fc.Blast.Known)
	assert.Contains(t, fc.Blast.UnmeasuredReason, "connects only to placeholders")
	assert.False(t, fc.Reasoning.BlastRadiusKnown, "the recorded zero is withdrawn")
	assert.Contains(t, fc.Narrative, "The blast radius is unmeasured:")
}
