package respond

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/memory"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/internal/policy"
)

// A decision whose blast radius is a floor reaches the webhook receiver with
// blast_radius_lower_bound, additively: a measured exact count says false.
func TestDecisionWebhook_CarriesBlastRadiusLowerBound(t *testing.T) {
	n, ct := testNotifier("s")
	exact := hookDecision
	exact.BlastRadius, exact.BlastRadiusKnown = 3, true
	require.NoError(t, n.Notify(context.Background(), finding.Finding{ID: "f1"}, exact, ContextPack{}))
	require.Contains(t, string(ct.body), `"blast_radius_lower_bound":false`)

	floor := exact
	floor.BlastRadius, floor.BlastRadiusLowerBound = 1, true
	require.NoError(t, n.Notify(context.Background(), finding.Finding{ID: "f1"}, floor, ContextPack{}))
	var p GraphDecisionPayload
	require.NoError(t, json.Unmarshal(ct.body, &p))
	require.True(t, p.Decision.BlastRadiusLowerBound)
	require.Equal(t, 1, p.Decision.BlastRadius)
}

type fakeFloorBlast struct{ fakeBlast }

func (f fakeFloorBlast) BlastRadius(ctx context.Context, id string, depth int) (asset.BlastRadius, error) {
	br, err := f.fakeBlast.BlastRadius(ctx, id, depth)
	br.LowerBound = "data-plane grants are not modelled"
	return br, err
}

// A decision on a floor carries the flag to the decision, its audit details
// (which the refine prompt and the Decisions page read) and the cache entry
// (which the governance queue reads).
func TestDecide_BlastRadiusLowerBound_PropagatesToDecisionAuditAndCache(t *testing.T) {
	audit := &fakeAudit{}
	cache := newFakeCache()
	svc := NewService(
		fakeReasoner{plan: Plan{ActionClass: ClassRemediate, Summary: "fix it now", Rationale: testRationale}},
		fakeGate{decision: policy.Decision{Escalate: true}},
		fakeConfidence{band: memory.BandInsufficient},
		fakeFloorBlast{fakeBlast{n: 1}},
		audit, cache, nil, nil,
	)
	svc.now = func() time.Time { return time.Unix(0, 0).UTC() }

	d, err := svc.Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.True(t, d.BlastRadiusKnown)
	require.True(t, d.BlastRadiusLowerBound)
	require.Len(t, audit.events, 1)
	var details map[string]any
	require.NoError(t, json.Unmarshal([]byte(audit.events[0].Details), &details))
	require.Equal(t, true, details["blast_radius_lower_bound"])
	require.True(t, cache.entries[aFinding.ID].BlastRadiusLowerBound)
}

// The refine prompt reads the stored decision: a floor says "at least N" and
// what is not modelled, never a bare count.
func TestRefineBlastRadius_LowerBound(t *testing.T) {
	require.Equal(t, "2 assets", refineBlastRadius(map[string]any{"blast_radius_known": true, "blast_radius": 2}))
	got := refineBlastRadius(map[string]any{"blast_radius_known": true, "blast_radius": 1, "blast_radius_lower_bound": true})
	require.True(t, strings.HasPrefix(got, "at least 1 assets (a lower bound: "), got)
	require.Contains(t, got, graphschema.BlastLowerBoundNote)
	// A count at the walk's budget was cut by it, stored as a JSON number.
	capped := refineBlastRadius(map[string]any{"blast_radius_known": true, "blast_radius": float64(graphschema.BlastNodeBudget), "blast_radius_lower_bound": true})
	require.Contains(t, capped, graphschema.BlastBudgetNote)
	require.NotContains(t, capped, "AWS identity")
	// A recorded reason is used as it is: both gaps of a cut identity walk.
	dual := refineBlastRadius(map[string]any{"blast_radius_known": true, "blast_radius": float64(graphschema.BlastNodeBudget), "blast_radius_lower_bound": true,
		"blast_radius_lower_bound_reason": graphschema.BlastFloorReason(true, graphschema.BlastLowerBoundNote)})
	require.Contains(t, dual, graphschema.BlastBudgetNote)
	require.Contains(t, dual, graphschema.BlastIdentityAlsoNote)
	require.Equal(t, "unmeasured (lookup failed)",
		refineBlastRadius(map[string]any{"blast_radius_known": false, "blast_radius": 0, "blast_radius_lower_bound": true}))
}

// The circuit breaker cannot clear a destructive action whose radius is a
// floor below its threshold: what the walk could not model may exceed it.
func TestCoVe_DestructiveActionOnAFloorNeedsAHuman(t *testing.T) {
	br := seed(asset.Asset{ID: "role-1", Type: "iam_role"}, 1)
	br.LowerBound = "data-plane grants are not modelled"
	r := verify(Plan{ActionClass: ClassIsolate}, finding.Finding{Score: 40}, br, true, ExposureFlags{}, highConf())
	require.True(t, r.escalate)
	require.Contains(t, strings.Join(r.concerns, "\n"), "only a lower bound")

	r = verify(Plan{ActionClass: ClassRemediate}, finding.Finding{Score: 40}, br, true, ExposureFlags{}, highConf())
	require.NotContains(t, strings.Join(r.concerns, "\n"), "only a lower bound", "a non-destructive plan is not held for it")
}
