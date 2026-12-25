package govern

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

// A plan decided under an older reasoning logic version may say what the
// current logic forbids ("the role is not privileged" beside an unknown
// tier). The approval queue never shows it as the card's plan, says how many
// such decisions the card holds, and an approval of it is refused until it is
// decided again; deny and risk-accept still resolve it.
func TestQueueAndResolve_StalePlanIsNeverApprovedAsCurrent(t *testing.T) {
	pending := fakePending{entries: []reasoncache.Entry{
		{FindingID: "f1", ActionClass: "isolate", Summary: "The role is not privileged; isolate it", Outcome: "parked_for_approval", LogicVersion: "v2"},
		{FindingID: "f2", ActionClass: "isolate", Summary: "Isolate the host", Outcome: "parked_for_approval"},
	}}
	finds := fakeFindings{byID: map[string]finding.Finding{
		"f1": {ID: "f1", CheckID: "gd-exfil", ResourceID: "r1"},
		"f2": {ID: "f2", CheckID: "gd-exfil", ResourceID: "r2"},
	}}

	items, err := queueItemsOf(svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{}).Queue(context.Background(), ""))
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, 1, items[0].StaleCount)
	require.Equal(t, "Isolate the host", items[0].Summary, "the card's plan is a current decision's, never the stale one")

	s := svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{})
	err = s.Resolve(context.Background(), ResolveInput{FindingIDs: []string{"f1", "f2"}, ActionClass: "isolate", Verdict: VerdictApproved, Actor: "gov@x.example"})
	require.ErrorIs(t, err, ErrStalePlan)

	only := fakePending{entries: pending.entries[:1]}
	items, err = queueItemsOf(svc(&fakeVerdicts{}, only, finds, &fakeOutcomes{}, &fakeAudit{}).Queue(context.Background(), ""))
	require.NoError(t, err)
	require.Empty(t, items[0].Summary, "a card holding only a stale decision shows no plan")

	verdicts := &fakeVerdicts{}
	s = svc(verdicts, pending, finds, &fakeOutcomes{}, &fakeAudit{})
	require.NoError(t, s.Resolve(context.Background(), ResolveInput{FindingIDs: []string{"f1"}, Verdict: VerdictDenied, Actor: "gov@x.example"}))
	require.Len(t, verdicts.upserts, 1, "a stale decision can still be denied")
}
