package respond

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// namedMembers walks from the seed to databases with the given names: the
// same kind and environment each time, so the evidence does not move.
type namedMembers struct{ names []string }

func (b namedMembers) BlastRadius(_ context.Context, seed string, _ int) (asset.BlastRadius, error) {
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: seed, Type: "ec2_instance"}}}
	for _, n := range b.names {
		br.Assets = append(br.Assets, asset.Asset{ID: "db-" + n, Name: n, Type: "rds_instance"})
	}
	return br, nil
}

func (namedMembers) ResolveID(_ context.Context, identifier string) (string, error) {
	return identifier, nil
}

// riskOn ranks every member so the prompt lists it by name.
type riskOn struct{}

func (riskOn) RiskByResource(_ context.Context, ids []string) (map[string]asset.AssetRisk, error) {
	out := map[string]asset.AssetRisk{}
	for _, id := range ids {
		out[id] = asset.AssetRisk{Count: 1, MaxScore: 60}
	}
	return out, nil
}

// planReasoner answers with each rationale in turn.
type planReasoner struct {
	rationales []string
	n          int
}

func (r *planReasoner) Reason(context.Context, ContextPack) (Plan, error) {
	rationale := r.rationales[min(r.n, len(r.rationales)-1)]
	r.n++
	return Plan{ActionClass: ClassRemediate, Summary: "fix it now", Rationale: rationale}, nil
}

func decideOver(t *testing.T, rsn Reasoner, cache *fakeCache, blast BlastRadiusProvider) Decision {
	t.Helper()
	svc := escalatingSvc(rsn, cache, blast, &fakeAudit{}, nil).WithRisk(riskOn{})
	d, err := svc.Decide(context.Background(), aFinding)
	require.NoError(t, err)
	return d
}

// A plan naming a database the prompt listed is not reused once another
// database of the same kind took its place, though the evidence (kinds and
// counts) did not move and the names hold no digit for the name check to
// catch: the shown names are in the reuse fingerprint.
func TestDecide_SwappedNamedMemberIsReasonedAgain(t *testing.T) {
	cache := newFakeCache()
	rsn := &planReasoner{rationales: []string{
		"payments-db is reachable from the host; rotate its credentials",
		"orders-db is reachable from the host; rotate its credentials",
	}}
	first := decideOver(t, rsn, cache, namedMembers{names: []string{"payments-db"}})
	second := decideOver(t, rsn, cache, namedMembers{names: []string{"orders-db"}})
	require.Equal(t, first.Evidence, second.Evidence, "the same evidence")
	require.Equal(t, 2, rsn.n, "the swapped name is reasoned again")
	require.Contains(t, second.Plan.Rationale, "orders-db")
	require.NotContains(t, cache.entries[aFinding.ID].Rationale, "payments-db")

	// The same member again reuses the plan.
	third := decideOver(t, rsn, cache, namedMembers{names: []string{"orders-db"}})
	require.Equal(t, 2, rsn.n)
	require.Equal(t, second.Plan.Rationale, third.Plan.Rationale)
}

// A plan reused on unchanged evidence that states a count the pack no longer
// has (2 pods became 3, the same doubling bucket) is reasoned again.
func TestDecide_StaleCountIsReasonedAgain(t *testing.T) {
	cache := newFakeCache()
	rsn := &planReasoner{rationales: []string{
		"the host reaches 2 assets; patch it",
		"the host reaches 3 assets; patch it",
	}}
	decideOver(t, rsn, cache, pods("pod-a", "pod-b"))
	d := decideOver(t, rsn, cache, pods("pod-c", "pod-d", "pod-e"))
	require.Equal(t, 2, rsn.n, "the stated count is reasoned again")
	require.Contains(t, d.Plan.Rationale, "3 assets")

	// The same count under new ids reuses it.
	decideOver(t, rsn, cache, pods("pod-f", "pod-g", "pod-h"))
	require.Equal(t, 2, rsn.n)
}
