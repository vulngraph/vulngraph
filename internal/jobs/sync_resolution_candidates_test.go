package jobs

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type candidateLifecycler struct {
	fakeLifecycler
	candidates []finding.ResolutionCandidate
	err        error
	reads      int
}

func (f *candidateLifecycler) ResolutionCandidatesByResourceIDs(context.Context, []string) ([]finding.ResolutionCandidate, error) {
	f.reads++
	return f.candidates, f.err
}

func TestResolutionCandidateReadAndScopedRecheck(t *testing.T) {
	ctx := context.Background()
	svc := &candidateLifecycler{candidates: []finding.ResolutionCandidate{
		{ID: "eligible", Source: "cspm", ResourceID: "asset", CheckID: "daily"},
		{ID: "other-check", Source: "cspm", ResourceID: "asset", CheckID: "other"},
	}}
	target := []asset.Asset{{ID: "asset"}}
	scoped := checkScopedLifecycler{findingLifecycler: svc, checkIDs: map[string]bool{"daily": true}}
	reconcileResolvedFindings(ctx, scoped, nil, target, nil, false)
	require.Equal(t, 1, svc.reads)
	require.Empty(t, svc.calls, "production capability must avoid full ByResourceIDs")
	require.Len(t, svc.resolved, 1)
	require.Equal(t, "eligible", svc.resolved[0].ID)
	svc.resolved = nil
	svc.err = errors.New("candidate read failed")
	reconcileResolvedFindings(ctx, scoped, nil, target, nil, false)
	require.Empty(t, svc.resolved, "read failure must not authorize resolution")
}
