package govern

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

// resolveShown resolves as the queue card does: with the digest of the plan
// its decisions show now (QueueItem.PlanDigest).
func resolveShown(s *Service, in ResolveInput) error {
	pend, _ := s.pending.ListPending(context.Background(), reasoncache.PendingQuery{Limit: pendingScanLimit})
	var shown []reasoncache.PlanShown
	for _, e := range pend {
		if slices.Contains(in.FindingIDs, e.FindingID) {
			shown = append(shown, e.Shown())
		}
	}
	if in.PlanDigest == "" {
		in.PlanDigest = reasoncache.PlanDigest(shown)
	}
	return s.Resolve(context.Background(), in)
}

// parkedEntry is f1 parked on evidence ev with full fingerprint fp, as the
// reasoning cache holds it.
// parkedEntry is a current decision as the store returns it (versioned), so a
// test that clusters it directly sees what the queue does.
func parkedEntry(fp, ev, class string) reasoncache.Entry {
	return versioned(reasoncache.Entry{FindingID: "f1", ActionClass: class, Outcome: "parked_for_approval",
		ConfidenceBand: "medium", SafetyBand: "caution", Fingerprint: fp, EvidenceFingerprint: ev,
		Summary: "block public access on the bucket", BlastRadius: 3, BlastRadiusKnown: true})
}

func bindingLink(e reasoncache.Entry) LinkClaims {
	return LinkClaims{
		FindingIDs: []string{"f1"}, SetHash: decisionSetHash([]string{"f1"}, map[string]string{"f1": e.Binding()}),
		PlanDigest:  reasoncache.PlanDigest([]reasoncache.PlanShown{e.Shown()}),
		ActionClass: e.ActionClass, Verdict: VerdictApproved, Nonce: "n1", Recipient: "sec@example.com",
		ExpiresAt: time.Now().Add(time.Hour),
	}
}

func linkSvc(verdicts *statefulVerdicts, now reasoncache.Entry) *Service {
	return svc(verdicts, fakePending{entries: []reasoncache.Entry{now}}, s3Findings("f1"), &fakeOutcomes{}, &fakeAudit{}).
		WithLinkNonces(&fakeNonces{spent: map[string]bool{}})
}

// An emailed approval link is bound to the decision's evidence and
// conclusion: a rollout that replaces the pods under it changes the full
// fingerprint, not the link's validity, as long as the plan the email showed
// is the plan shown now. New evidence, a changed conclusion, or a plan that
// changed since the email void it.
func TestResolveByLink_BindingSurvivesChurnNotChange(t *testing.T) {
	sent := parkedEntry("fp-before-rollout", "ev1", "remediate")
	for name, tc := range map[string]struct {
		now     reasoncache.Entry
		refusal error
	}{
		"pods rescheduled":   {now: parkedEntry("fp-after-rollout", "ev1", "remediate")},
		"new evidence":       {now: parkedEntry("fp-after-rollout", "ev2", "remediate"), refusal: ErrTargetMismatch},
		"another conclusion": {now: func() reasoncache.Entry { e := sent; e.SafetyBand = "risky"; return e }(), refusal: ErrTargetMismatch},
		"churn and new text": {now: func() reasoncache.Entry {
			e := parkedEntry("fp-after-rollout", "ev1", "remediate")
			e.Summary = "delete the bucket policy"
			return e
		}(), refusal: ErrPlanChanged},
		"churn and a new count": {now: func() reasoncache.Entry {
			e := parkedEntry("fp-after-rollout", "ev1", "remediate")
			e.BlastRadius = 7
			return e
		}(), refusal: ErrPlanChanged},
	} {
		t.Run(name, func(t *testing.T) {
			verdicts := &statefulVerdicts{resolved: map[string]string{}}
			nonces := &fakeNonces{spent: map[string]bool{}}
			link := bindingLink(sent)
			err := linkSvc(verdicts, tc.now).WithLinkNonces(nonces).ResolveByLink(context.Background(), link)
			if tc.refusal == nil {
				require.NoError(t, err)
				require.Equal(t, map[string]string{"f1": tc.now.Binding()}, verdicts.resolved, "the verdict is stored with the binding")
				return
			}
			require.ErrorIs(t, err, tc.refusal)
			require.Empty(t, verdicts.resolved)
			// The link itself is checked against the plan its email showed, before
			// it is spent: a refusal sends the reader to review the plan and
			// leaves no half-used link behind, whatever a later check would say.
			require.False(t, nonces.spent[link.Nonce], "a refused link is not spent")
			if errors.Is(tc.refusal, ErrPlanChanged) {
				require.Contains(t, err.Error(), "review it in Vulngraph")
			}
		})
	}
}

// A reasoning-logic bump reasons the plan again: when its text changed, the
// emailed link no longer approves what is shown and is refused, with the
// reader sent to review the plan in Vulngraph.
func TestResolveByLink_LogicVersionBumpWithNewTextIsRefused(t *testing.T) {
	sent := parkedEntry("fp-v4", "ev1", "remediate")
	now := parkedEntry("fp-v5", "ev1", "remediate")
	now.Summary = "block public access on the bucket and rotate its keys"
	err := linkSvc(&statefulVerdicts{resolved: map[string]string{}}, now).ResolveByLink(context.Background(), bindingLink(sent))
	require.ErrorIs(t, err, ErrPlanChanged)
	require.Contains(t, err.Error(), "review it in Vulngraph")
}

// A link sent before plans were digested carries none: it cannot say which
// plan its reader saw, so it is refused rather than approving today's.
func TestResolveByLink_LinkWithoutPlanDigestIsRefused(t *testing.T) {
	e := parkedEntry("fp1", "ev1", "remediate")
	claims := bindingLink(e)
	claims.PlanDigest = ""
	require.ErrorIs(t, linkSvc(&statefulVerdicts{resolved: map[string]string{}}, e).ResolveByLink(context.Background(), claims), ErrPlanChanged)
}

// A queue approval approves the plan its card showed: one sent with the
// digest of an older summary is refused, a denial needs none.
func TestResolve_ApprovalOfAChangedPlanIsRefused(t *testing.T) {
	shown := parkedEntry("fp1", "ev1", "remediate")
	now := shown
	now.Summary = "delete the bucket policy"
	s := svc(&fakeVerdicts{}, fakePending{entries: []reasoncache.Entry{now}}, s3Findings("f1"), &fakeOutcomes{}, &fakeAudit{})
	old := reasoncache.PlanDigest([]reasoncache.PlanShown{shown.Shown()})
	for _, v := range []Verdict{VerdictApproved, VerdictRiskAccepted} {
		require.ErrorIs(t, s.Resolve(context.Background(), ResolveInput{FindingIDs: []string{"f1"}, Verdict: v, Actor: "gov@x.example", PlanDigest: old}), ErrPlanChanged)
		require.ErrorIs(t, s.Resolve(context.Background(), ResolveInput{FindingIDs: []string{"f1"}, Verdict: v, Actor: "gov@x.example"}), ErrPlanChanged,
			"no digest approves nothing")
	}
	require.NoError(t, s.Resolve(context.Background(), ResolveInput{FindingIDs: []string{"f1"}, Verdict: VerdictDenied, Actor: "gov@x.example"}))
}

// The digest covers the conclusion too: a confidence drop or a policy change
// that turns the decision under the very same summary is another plan, and an
// approval sent from the card that showed the old conclusion is refused.
func TestResolve_ApprovalOfAChangedConclusionUnderTheSameTextIsRefused(t *testing.T) {
	shown := parkedEntry("fp1", "ev1", "remediate")
	for name, change := range map[string]func(*reasoncache.Entry){
		"confidence drop": func(e *reasoncache.Entry) { e.ConfidenceBand = "low" },
		"riskier":         func(e *reasoncache.Entry) { e.SafetyBand = "risky" },
		"new guardrail":   func(e *reasoncache.Entry) { e.CoVeConcerns = []string{"destructive action on a production asset"} },
		"a floor":         func(e *reasoncache.Entry) { e.BlastRadiusLowerBound = true },
	} {
		t.Run(name, func(t *testing.T) {
			now := shown
			change(&now)
			require.Equal(t, shown.Summary, now.Summary)
			s := svc(&fakeVerdicts{}, fakePending{entries: []reasoncache.Entry{now}}, s3Findings("f1"), &fakeOutcomes{}, &fakeAudit{})
			err := s.Resolve(context.Background(), ResolveInput{FindingIDs: []string{"f1"}, Verdict: VerdictApproved, Actor: "gov@x.example",
				PlanDigest: reasoncache.PlanDigest([]reasoncache.PlanShown{shown.Shown()})})
			require.ErrorIs(t, err, ErrPlanChanged)
		})
	}
}

// The queue card carries the digest an approval sends back. When the plan is
// re-reasoned into new text on the same binding, the card shows the new text
// under a new digest, so an approval sent from the old card is refused.
func TestClusterQueue_CarriesThePlanDigest(t *testing.T) {
	e := parkedEntry("fp1", "ev1", "remediate")
	items, _ := clusterQueue([]reasoncache.Entry{e}, s3Findings("f1").byID)
	require.Len(t, items, 1)
	require.Equal(t, reasoncache.PlanDigest([]reasoncache.PlanShown{e.Shown()}), items[0].PlanDigest)

	reworded := parkedEntry("fp2", "ev1", "remediate")
	reworded.Summary = "delete the bucket policy"
	require.Equal(t, e.Binding(), reworded.Binding())
	now, _ := clusterQueue([]reasoncache.Entry{reworded}, s3Findings("f1").byID)
	require.Equal(t, "delete the bucket policy", now[0].Summary)
	require.NotEqual(t, items[0].PlanDigest, now[0].PlanDigest)
	s := svc(&fakeVerdicts{}, fakePending{entries: []reasoncache.Entry{reworded}}, s3Findings("f1"), &fakeOutcomes{}, &fakeAudit{})
	require.ErrorIs(t, s.Resolve(context.Background(), ResolveInput{FindingIDs: []string{"f1"}, Verdict: VerdictApproved,
		Actor: "gov@x.example", PlanDigest: items[0].PlanDigest}), ErrPlanChanged)
}

// A resolved verdict stays resolved while the pods under the decision are
// rescheduled, and the finding comes back when its evidence changes. A
// verdict stored before the binding existed holds while its full
// fingerprint does.
func TestBoundTo(t *testing.T) {
	resolved := parkedEntry("fp-before", "ev1", "modify")
	require.True(t, boundTo(resolved.Binding(), parkedEntry("fp-after", "ev1", "modify")), "churn keeps the verdict")
	require.False(t, boundTo(resolved.Binding(), parkedEntry("fp-after", "ev2", "modify")), "new evidence re-surfaces it")
	require.False(t, boundTo(resolved.Binding(), parkedEntry("fp-after", "ev1", "remediate")), "a new conclusion re-surfaces it")
	require.True(t, boundTo("fp-before", parkedEntry("fp-before", "ev1", "modify")), "a legacy verdict holds on its fingerprint")
	require.False(t, boundTo("fp-before", parkedEntry("fp-after", "ev1", "modify")))
	require.False(t, boundTo("", reasoncache.Entry{FindingID: "f1"}), "no verdict fingerprint holds nothing")
}

// legacyConcernEntry is a decision recorded under 0871058d: it carries the
// dependents concern in its old wording.
func legacyConcernEntry(ev string) reasoncache.Entry {
	e := parkedEntry("fp-1", ev, "remediate")
	e.CoVeConcerns = []string{reasoncache.NoDependentsConcern + "its dependents were not measured as zero: 8"}
	return e
}

// A verdict stored, or a link signed, before ConcernDigest keyed the
// dependents concern by its lead carries the binding of that time. It still
// holds for the unchanged decision: the change reworded a concern, not the
// decision. An unrelated binding, or new evidence, still does not.
func TestLegacyConcernBindingStillBinds(t *testing.T) {
	e := legacyConcernEntry("ev1")
	legacy := e.LegacyBinding()
	require.NotEqual(t, e.Binding(), legacy, "the digest change moved the binding")
	require.True(t, boundTo(legacy, e))
	require.False(t, boundTo("unrelated", e))
	require.False(t, boundTo(legacy, legacyConcernEntry("ev2")), "new evidence re-surfaces the finding")

	// The queue keeps the verdict: the decision does not re-enter.
	q, err := svc(&fakeVerdicts{resolved: map[string]string{"f1": legacy}}, fakePending{entries: []reasoncache.Entry{e}}, s3Findings("f1"), &fakeOutcomes{}, &fakeAudit{}).
		Queue(context.Background(), "")
	require.NoError(t, err)
	require.Empty(t, q.Items)

	// An emailed link signed with the legacy binding still resolves.
	link := bindingLink(e)
	link.SetHash = decisionSetHash([]string{"f1"}, map[string]string{"f1": legacy})
	link.PlanDigest = reasoncache.PlanDigest([]reasoncache.PlanShown{e.LegacyShown()})
	verdicts := &statefulVerdicts{resolved: map[string]string{}}
	require.NoError(t, linkSvc(verdicts, e).ResolveByLink(context.Background(), link))
	require.Equal(t, map[string]string{"f1": e.Binding()}, verdicts.resolved, "the new verdict is stored with the binding of now")

	other := bindingLink(legacyConcernEntry("ev2"))
	require.ErrorIs(t, linkSvc(&statefulVerdicts{resolved: map[string]string{}}, e).ResolveByLink(context.Background(), other), ErrTargetMismatch)
}
