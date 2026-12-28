package respond

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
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

// The member names the reuse fingerprint carries do not follow risk scores:
// the same members (here under new ids, as a replaced instance keeps its
// name) with scores drifting within their band, which reorders the top five
// the prompt lists, give the same reuse fingerprint; a member swapped for
// another of its kind does not.
func TestReuseFingerprint_StableAcrossScoreDrift(t *testing.T) {
	names := []string{"payments-db", "orders-db", "ledger-db", "billing-db", "audit-db", "search-db", "cache-db"}
	reuseOf := func(round string, members []string, scores []uint8) string {
		br := asset.BlastRadius{Assets: []asset.Asset{{ID: aFinding.ResourceID, Type: "ec2_instance"}}}
		risk := reachRisk{byID: map[string]asset.AssetRisk{}, known: true}
		for i, n := range members {
			id := round + "-" + n
			br.Assets = append(br.Assets, asset.Asset{ID: id, Name: n, Type: "rds_instance"})
			risk.byID[id] = asset.AssetRisk{Count: 1, MaxScore: scores[i], Band: "high"}
		}
		pack := sweepPack(aFinding, br, nil, nil)
		pack.Blast = summarizeBlast(br, true, risk)
		return reasoncache.ReuseFingerprint(fingerprintInput(aFinding, br, pack,
			memberFacts{exposureKnown: true, exposureFresh: true, workloadsKnown: true}))
	}
	before := reuseOf("r1", names, []uint8{70, 71, 72, 73, 74, 75, 76})
	drifted := reuseOf("r2", names, []uint8{76, 75, 74, 73, 72, 71, 70})
	require.Equal(t, before, drifted, "a score drifting within its band moves nothing")

	swapped := slices.Clone(names)
	swapped[0] = "refunds-db"
	require.NotEqual(t, before, reuseOf("r3", swapped, []uint8{70, 71, 72, 73, 74, 75, 76}), "a swapped member does")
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
