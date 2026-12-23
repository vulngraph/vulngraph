package jobs

import (
	"context"
	"testing"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/belief"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// edgeTierRepo serves one exposed_to_internet edge of a given tier for any
// asset; every other repository method is unused here.
type edgeTierRepo struct {
	asset.Repo
	props map[string]string
}

func (r edgeTierRepo) EdgesOut(context.Context, string, string) ([]asset.Edge, error) {
	return []asset.Edge{{EdgeType: "exposed_to_internet", Properties: r.props}}, nil
}

// A possible-tier load balancer is still an internet entry point: the
// adjudicator's exposed-edge witness must fire for it, so a demotion is flagged
// for review instead of passing ungated. An observed none edge is not a witness.
func TestAdjudicateWorker_PossibleTierExposureFlagsDemotion(t *testing.T) {
	run := func(props map[string]string) belief.Belief {
		src, store := eligibleFindings(
			finding.Finding{ID: "f1", ResourceID: "lb-1", Title: "open listener", Score: 95, ScoreBand: "page"},
		)
		w := &AdjudicateWorker{
			findings:    src,
			assembler:   &fakeAssembler{},
			exposedEdge: asset.NewService(edgeTierRepo{props: props}),
			adjudicator: belief.NewAdjudicator(store, &recordingSampler{}, belief.DefaultSweepConfig()),
		}
		require.NoError(t, w.Work(context.Background(), &river.Job[AdjudicateArgs]{}))
		require.Len(t, store.saved, 1)
		return store.saved[0]
	}
	for name, props := range map[string]map[string]string{
		"possible": {asset.EdgePropPublicAccess: asset.PublicAccessPossible},
		"untiered": nil,
	} {
		require.Equal(t, belief.StatusProposed, run(props).Status, name)
	}
	require.Equal(t, belief.StatusConfirmed, run(map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessNone}).Status)
}
