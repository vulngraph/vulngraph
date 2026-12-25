package findingctx

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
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

func sessionCtx(role auth.Role) context.Context {
	return auth.ContextWithUser(context.Background(), auth.User{ID: "u1", Email: "person@example.com", Role: role})
}

// The live shape: a must-fix GuardDuty finding's plan was decided before the
// reasoning logic showed the model an identity's privilege tier, and says
// "the graph shows the role is not privileged" while the same response
// reports the tier unknown. The read served it as current reasoning, with no
// version, and nothing re-decided it. A plan decided under an older logic
// version is withheld from summary and rationale, kept under the stale
// fields with the version it was decided under, and queued for a fresh
// decision by a signed-in read. A current plan is served as it is.
func TestContext_StalePlanIsWithheldAndRequeued(t *testing.T) {
	plan := reasoncache.Entry{ActionClass: "isolate", Summary: "Contain the role", Rationale: "The graph shows the role is not privileged."}
	find := fakeFindings{f: finding.Finding{ID: "f1", Score: 81}}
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
			fc, err := svc(find, tc.reason, fakeFactors{}).WithRequeuer(rq, true).Context(sessionCtx(auth.RoleViewer), "f1")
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
			if !tc.requeued {
				require.Contains(t, r.NotRequeuedReason, "queueing a fresh decision failed")
			}
		})
	}
}

// A stale plan the decide worker would refuse is not queued, and says why:
// queueing it would read "queued" forever. A read that may not spend an LLM
// call (an API key, an agent) queues nothing either; an admin's does.
func TestContext_StalePlanIsQueuedOnlyWhenItCanBeDecidedAgain(t *testing.T) {
	stale := fakeReason{entry: reasoncache.Entry{ActionClass: "isolate", Summary: "s", LogicVersion: "v2"}}
	live := finding.Finding{ID: "f1", Score: 81}
	keyCtx := auth.ContextWithAPIKey(sessionCtx(auth.RoleViewer), auth.APIKeyRecord{ID: "k1"})
	for _, tc := range []struct {
		name      string
		f         finding.Finding
		reasoning bool
		ctx       context.Context
		want      string // "" = queued
	}{
		{"resolved", finding.Finding{ID: "f1", Score: 81, ResolvedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}, true, sessionCtx(auth.RoleViewer), "the finding is resolved"},
		{"below the reasoning threshold", finding.Finding{ID: "f1", Score: 20}, true, sessionCtx(auth.RoleViewer), "its score 20 is below the reasoning threshold"},
		{"alert-only", finding.Finding{ID: "f1", Score: 81, Source: finding.AlertOnlySource}, true, sessionCtx(auth.RoleViewer), "an alert-only finding is never decided again"},
		{"no LLM", live, false, sessionCtx(auth.RoleViewer), "no LLM is configured"},
		{"API key read", live, true, keyCtx, "an API key or agent read never spends an LLM call"},
		{"unauthenticated", live, true, context.Background(), "an API key or agent read never spends an LLM call"},
		{"admin read with a key", live, true, auth.ContextWithAPIKey(sessionCtx(auth.RoleAdmin), auth.APIKeyRecord{ID: "k1"}), ""},
		{"signed-in session", live, true, sessionCtx(auth.RoleViewer), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rq := &fakeRequeuer{}
			fc, err := svc(fakeFindings{f: tc.f}, stale, fakeFactors{}).WithRequeuer(rq, tc.reasoning).Context(tc.ctx, "f1")
			require.NoError(t, err)
			r := fc.Reasoning
			require.True(t, r.Stale)
			if tc.want == "" {
				require.True(t, r.Requeued)
				require.Equal(t, []string{"f1"}, rq.calls)
				return
			}
			require.False(t, r.Requeued)
			require.Empty(t, rq.calls)
			require.Contains(t, r.NotRequeuedReason, tc.want)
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
