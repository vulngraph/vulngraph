package findingctx

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

type fakeRequeuer struct {
	calls []string
	err   error
}

func (r *fakeRequeuer) RequeueDecide(_ context.Context, f finding.Finding) error {
	r.calls = append(r.calls, f.ID)
	return r.err
}

// The live shape: a must-fix GuardDuty finding's plan was decided before the
// reasoning logic showed the model an identity's privilege tier, and says
// "the graph shows the role is not privileged" while the same response
// reports the tier unknown. The read served it as current reasoning, with no
// version, and nothing re-decided it. A plan decided under an older logic
// version is withheld from summary and rationale, kept under the stale
// fields with the version it was decided under, and queued for a fresh
// decision. A current plan is served as it is, and queues nothing.
func TestContext_StalePlanIsWithheldAndRequeued(t *testing.T) {
	plan := reasoncache.Entry{ActionClass: "isolate", Summary: "Contain the role", Rationale: "The graph shows the role is not privileged."}
	find := fakeFindings{f: finding.Finding{ID: "f1"}}
	for _, tc := range []struct {
		name        string
		reason      fakeReason
		requeueErr  error
		stale       bool
		version     string
		requeued    bool
		reasonWords string
	}{
		{"older version", fakeReason{entry: withVersion(plan, "v2")}, nil, true, "v2", true, "decided under reasoning logic v2; the current logic is " + reasoncache.LogicVersion},
		{"version never recorded", fakeReason{entry: plan, unversioned: true}, nil, true, "", true, "decided before reasoning logic versions were recorded"},
		{"requeue failed", fakeReason{entry: withVersion(plan, "v2")}, errors.New("respond queue at capacity"), true, "v2", false, "v2"},
		{"current version", fakeReason{entry: plan}, nil, false, "", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rq := &fakeRequeuer{err: tc.requeueErr}
			fc, err := svc(find, tc.reason, fakeFactors{}).WithRequeuer(rq).Context(context.Background(), "f1")
			require.NoError(t, err)
			r := fc.Reasoning
			require.NotNil(t, r)
			require.Equal(t, tc.stale, r.Stale)
			require.Equal(t, tc.requeued, r.Requeued)
			if !tc.stale {
				require.Equal(t, plan.Summary, r.Summary)
				require.Equal(t, plan.Rationale, r.Rationale)
				require.Empty(t, rq.calls, "a current plan queues nothing")
				return
			}
			require.Empty(t, r.Summary, "a stale plan is never the current summary")
			require.Empty(t, r.Rationale, "nor the current rationale")
			require.Equal(t, plan.Summary, r.StaleSummary)
			require.Equal(t, plan.Rationale, r.StaleRationale)
			require.Equal(t, tc.version, r.LogicVersion)
			require.Equal(t, reasoncache.LogicVersion, r.CurrentLogicVersion)
			require.Contains(t, r.StaleReason, tc.reasonWords)
			require.Equal(t, []string{"f1"}, rq.calls)
		})
	}
}

func withVersion(e reasoncache.Entry, v string) reasoncache.Entry {
	e.LogicVersion = v
	return e
}

func TestEntryStale(t *testing.T) {
	require.False(t, reasoncache.Entry{LogicVersion: reasoncache.LogicVersion}.Stale())
	require.True(t, reasoncache.Entry{LogicVersion: "v1"}.Stale())
	require.True(t, reasoncache.Entry{}.Stale(), "a version nobody recorded is not the current one")
}
