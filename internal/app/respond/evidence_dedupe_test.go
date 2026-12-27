package respond

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/memory"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/policy"
)

// namedBlast walks to the seed plus the given members, as the graph does: a
// rollout replaces pods and tasks, so the ids it reaches change between
// sweeps while their kinds and number do not.
type namedBlast struct {
	members []asset.Asset
	unread  bool // the walk could not read its members' rows
}

func pods(ids ...string) namedBlast {
	b := namedBlast{}
	for _, id := range ids {
		b.members = append(b.members, asset.Asset{ID: id, Type: "k8s_pod"})
	}
	return b
}

func (b namedBlast) BlastRadius(_ context.Context, seed string, _ int) (asset.BlastRadius, error) {
	return asset.BlastRadius{Assets: append([]asset.Asset{{ID: seed, Type: "ec2_instance"}}, b.members...),
		MemberFactsUnread: b.unread}, nil
}

func (namedBlast) ResolveID(_ context.Context, identifier string) (string, error) {
	return identifier, nil
}

// fakeMemberFacts serves member rows and exposure claims; stale is an
// exposure sweep that is not fresh.
type fakeMemberFacts struct {
	claims map[string]string
	rows   map[string]asset.Asset
	err    error
	stale  bool
}

func (f fakeMemberFacts) ByIDs(_ context.Context, ids []string) ([]asset.Asset, error) {
	if f.err != nil {
		return nil, f.err
	}
	var out []asset.Asset
	for _, id := range ids {
		if r, ok := f.rows[id]; ok {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f fakeMemberFacts) ExposureClaimsFresh(context.Context, []string) (map[string]string, bool, error) {
	return f.claims, !f.stale, f.err
}

func gatedSvc(gate policy.Decision, rsn Reasoner, cache ReasoningCache, blast BlastRadiusProvider, audit *fakeAudit, notifier *fakeNotifier) *Service {
	svc := cacheSvcGate(rsn, cache, gate, 0, audit, notifier)
	svc.blast = blast
	return svc.WithMemberFacts(fakeMemberFacts{})
}

func escalatingSvc(rsn Reasoner, cache ReasoningCache, blast BlastRadiusProvider, audit *fakeAudit, notifier *fakeNotifier) *Service {
	return gatedSvc(policy.Decision{Escalate: true}, rsn, cache, blast, audit, notifier)
}

// sequencedReasoner answers with each rationale in turn.
type sequencedReasoner struct {
	rationales []string
	n          int
}

func (r *sequencedReasoner) Reason(context.Context, ContextPack) (Plan, error) {
	rationale := r.rationales[min(r.n, len(r.rationales)-1)]
	r.n++
	return Plan{ActionClass: ClassRemediate, Summary: "fix it now", Rationale: rationale}, nil
}

// An escalated finding whose blast radius reaches as many pods as before under
// new ids (rescheduled since the last sweep) rests on the same evidence: its
// plan, which names no pod, is reused rather than reasoned again (where the
// model could flip its class on the same evidence), and it is not logged, nor
// sent to a person, a second time.
func TestDecide_BlastMembershipChurn_SameConclusion_NotLoggedAgain(t *testing.T) {
	cache := newFakeCache()
	rsn := &countingReasoner{}
	audit := &fakeAudit{}
	notifier := &fakeNotifier{}

	_, err := escalatingSvc(rsn, cache, pods("pod-a", "pod-b"), audit, notifier).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	_, err = escalatingSvc(rsn, cache, pods("pod-c", "pod-d"), audit, notifier).Decide(context.Background(), aFinding)
	require.NoError(t, err)

	require.Equal(t, 1, rsn.n, "the same evidence is not asked of the model again")
	require.Len(t, audit.events, 1, "same evidence, same conclusion: not a new decision")
	require.Equal(t, 1, notifier.calls)
	evidence := cache.entries[aFinding.ID].EvidenceFingerprint
	require.NotEmpty(t, evidence, "the cache keeps the evidence it compared against")
	require.Contains(t, audit.events[0].Details, `"evidence":"`+evidence+`"`,
		"the trail logs the evidence, so the hotspot panel can tell a new footing from a repeat")
}

// Plan text naming a member is never reused across a member-id change: a plan
// that named the pod it reached last sweep is reasoned again, so no decision,
// cache entry or approval cites a pod a rollout replaced.
func TestDecide_Churn_NeverReusesTextNamingAGonePod(t *testing.T) {
	cache := newFakeCache()
	rsn := &sequencedReasoner{rationales: []string{
		"reachable through pod payments/api-7d9f8c6b5-x2k4q with a wide blast radius",
		"reachable through pod payments/api-7d9f8c6b5-q8z1m with a wide blast radius",
	}}
	audit := &fakeAudit{}

	_, err := escalatingSvc(rsn, cache, pods("payments/api-7d9f8c6b5-x2k4q"), audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	d, err := escalatingSvc(rsn, cache, pods("payments/api-7d9f8c6b5-q8z1m"), audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.Equal(t, 2, rsn.n)
	require.NotContains(t, d.Plan.Rationale, "x2k4q", "the gone pod is not cited")
	require.NotContains(t, cache.entries[aFinding.ID].Rationale, "x2k4q", "nor kept for the approver")
}

// A plan whose own grounding check flags a citation trips the same guardrail
// on every re-reason: that repeats the conclusion, so churn under it is not
// logged or notified again.
func TestDecide_GroundingConcernUnderChurn_NotLoggedAgain(t *testing.T) {
	cache := newFakeCache()
	rsn := &sequencedReasoner{rationales: []string{"reachable through i-0aaaaaaaaaaaaaaa1 with a wide blast radius"}}
	audit := &fakeAudit{}
	notifier := &fakeNotifier{}

	d, err := escalatingSvc(rsn, cache, pods("pod-a"), audit, notifier).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.True(t, containsConcern(d.CoVeConcerns, "possible hallucination"), "the citation trips grounding")
	_, err = escalatingSvc(rsn, cache, pods("pod-b"), audit, notifier).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.Equal(t, 2, rsn.n)
	require.Len(t, audit.events, 1)
	require.Equal(t, 1, notifier.calls)
}

// A radius that grows within its doubling (2 pods to 3) is the same
// evidence, so it is not logged again; but the cache, which the approver and
// the queue read, carries the current count, not the one last logged.
func TestDecide_BlastCountWithinABucket_CacheCarriesTheCurrentCount(t *testing.T) {
	cache := newFakeCache()
	rsn := &countingReasoner{}
	audit := &fakeAudit{}

	_, err := escalatingSvc(rsn, cache, pods("pod-a", "pod-b"), audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	_, err = escalatingSvc(rsn, cache, pods("pod-c", "pod-d", "pod-e"), audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.Len(t, audit.events, 1)
	require.Equal(t, 3, cache.entries[aFinding.ID].BlastRadius)
}

// A reasoning-logic bump changes the full fingerprint (every plan is reasoned
// again, never reused on its unchanged evidence) but not the evidence: a plan
// that reaches the same conclusion under it is no new decision.
func TestDecide_LogicVersionBump_ReasonsAgainNotLogged(t *testing.T) {
	cache := newFakeCache()
	rsn := &countingReasoner{}
	audit := &fakeAudit{}
	blast := pods("pod-a")

	_, err := escalatingSvc(rsn, cache, blast, audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	e := cache.entries[aFinding.ID]
	e.Fingerprint, e.LogicVersion = "fingerprinted under the previous LogicVersion", "v0"
	cache.entries[aFinding.ID] = e
	_, err = escalatingSvc(rsn, cache, blast, audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.Equal(t, 2, rsn.n, "the bump reasons the plan again")
	require.Len(t, audit.events, 1, "but it is no new footing")
}

// A changed conclusion under churned members is logged.
func TestDecide_MembershipChurn_ChangedConclusion_Records(t *testing.T) {
	cache := newFakeCache()
	rsn := &countingReasoner{}
	audit := &fakeAudit{}

	_, err := escalatingSvc(rsn, cache, pods("pod-a"), audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	_, err = gatedSvc(policy.Decision{NeedsApproval: true}, rsn, cache, pods("pod-b"), audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.Len(t, audit.events, 2, "the changed conclusion is logged")
	require.Equal(t, string(OutcomeParked), cache.entries[aFinding.ID].Outcome)
}

// A parked decision's approval binds to its evidence and conclusion, not its
// fingerprint: a rescheduled pod keeps the binding the emailed link was
// signed over (and so the link), and sends no new email.
func TestDecide_BindingSurvivesChurn(t *testing.T) {
	cache := newFakeCache()
	audit := &fakeAudit{}
	notifier := &recordingNotifier{}
	parks := policy.Decision{NeedsApproval: true}

	_, err := gatedSvc(parks, &countingReasoner{}, cache, pods("pod-a"), audit, nil).WithDecisionWebhook(notifier).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.Len(t, notifier.decisions, 1)
	bound := notifier.decisions[0].Binding
	require.NotEmpty(t, bound)
	require.Equal(t, bound, cache.entries[aFinding.ID].Binding(), "govern reads the binding back from the cache")

	d, err := gatedSvc(parks, &countingReasoner{}, cache, pods("pod-b"), audit, nil).WithDecisionWebhook(notifier).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.Len(t, notifier.decisions, 1, "no new email")
	require.Equal(t, bound, d.Binding)
	require.Equal(t, bound, cache.entries[aFinding.ID].Binding(), "the emailed link still matches, and a verdict still holds")
	require.NotEqual(t, notifier.decisions[0].Fingerprint, cache.entries[aFinding.ID].Fingerprint, "the fingerprint itself moved")
}

// summaryReasoner answers with each summary in turn.
type summaryReasoner struct {
	summaries []string
	n         int
}

func (r *summaryReasoner) Reason(context.Context, ContextPack) (Plan, error) {
	summary := r.summaries[min(r.n, len(r.summaries)-1)]
	r.n++
	return Plan{ActionClass: ClassRemediate, Summary: summary, Rationale: testRationale}, nil
}

// A parked decision re-reasoned into new wording on the same evidence and
// conclusion (its plan named a pod a rollout replaced) is no new decision: it
// is not logged or emailed again. The cache takes the new text, so the queue
// shows it under a new plan digest, and a link signed over the old text is
// refused (govern: TestResolveByLink_BindingSurvivesChurnNotChange).
func TestDecide_ParkedPlanTextChange_NoNewEmail_CacheTakesTheNewText(t *testing.T) {
	cache, audit := newFakeCache(), &fakeAudit{}
	notifier := &recordingNotifier{}
	rsn := &summaryReasoner{summaries: []string{"Block public access, then restart web-6b7c8d9f5-x2k4q", "Delete the bucket policy instead"}}
	parks := policy.Decision{NeedsApproval: true}
	for _, blast := range []namedBlast{pods("web-6b7c8d9f5-x2k4q"), pods("web-6b7c8d9f5-q8z2m")} {
		_, err := gatedSvc(parks, rsn, cache, blast, audit, nil).WithDecisionWebhook(notifier).Decide(context.Background(), aFinding)
		require.NoError(t, err)
	}
	require.Len(t, notifier.decisions, 1, "no new email")
	require.Len(t, audit.events, 1)
	entry := cache.entries[aFinding.ID]
	require.Equal(t, "Delete the bucket policy instead", entry.Summary, "the queue shows the new text")
	sent := notifier.decisions[0]
	emailed := reasoncache.PlanDigest([]reasoncache.PlanShown{{FindingID: aFinding.ID, Summary: sent.Plan.Summary,
		BlastRadius: sent.BlastRadius, BlastRadiusKnown: sent.BlastRadiusKnown, BlastRadiusLowerBound: sent.BlastRadiusLowerBound, Binding: sent.Binding}})
	require.NotEqual(t, emailed, reasoncache.PlanDigest([]reasoncache.PlanShown{entry.Shown()}),
		"under a new digest, which the emailed link's does not match")
	require.Equal(t, notifier.decisions[0].Binding, entry.Binding(), "though the binding is unchanged")
}

// The trail row carries the digest of what it shows, rebuilt from its
// details exactly as the cache entry's is, so the current row of a pending
// decision matches the queue. A row logged before the evidence existed
// cannot rebuild its conclusion and carries none.
func TestPlanDigestOf(t *testing.T) {
	entry := reasoncache.Entry{FindingID: "f1", Outcome: string(OutcomeParked), ActionClass: "remediate", ConfidenceBand: "medium",
		SafetyBand: "caution", CoVeConcerns: []string{"blast radius 12 above 10"}, EvidenceFingerprint: "ev1",
		Summary: "block public access", BlastRadius: 3, BlastRadiusKnown: true, BlastRadiusLowerBound: true}
	details := auditFor(Decision{FindingID: "f1", Outcome: OutcomeParked, Plan: Plan{ActionClass: ClassRemediate, Summary: "block public access"},
		ConfidenceBand: "medium", SafetyBand: "caution", CoVeConcerns: []string{"blast radius 12 above 10"}, Evidence: "ev1",
		BlastRadius: 3, BlastRadiusKnown: true, BlastRadiusLowerBound: true}).Details
	require.Equal(t, reasoncache.PlanDigest([]reasoncache.PlanShown{entry.Shown()}), planDigestOf("f1", details), "the row and the cache agree")
	require.Empty(t, planDigestOf("f1", `{"outcome":"parked_for_approval","summary":"block public access"}`), "no evidence: no digest")
	require.Empty(t, planDigestOf("f1", `{"outcome":"observed","summary":"block public access","evidence":"ev1"}`))
	require.Empty(t, planDigestOf("", details))
	require.Empty(t, planDigestOf("f1", "not json"))
}

// The trail keeps a row's plan_digest only while it is the finding's pending
// plan: an older row of the same finding, a row whose decision is no longer
// pending, and every row when the pending read fails offer no approval.
func TestKeepCurrentPlanDigests(t *testing.T) {
	entry := reasoncache.Entry{FindingID: "f1", Outcome: string(OutcomeParked), EvidenceFingerprint: "ev1", Summary: "now"}
	current := reasoncache.PlanDigest([]reasoncache.PlanShown{entry.Shown()})
	items := func() []DecisionResponse {
		return []DecisionResponse{{TargetID: "f1", PlanDigest: current}, {TargetID: "f1", PlanDigest: "an older plan"}, {TargetID: "f2", PlanDigest: "resolved"}}
	}
	got := items()
	(&Handler{current: fakeCurrentPlans{entries: []reasoncache.Entry{entry}}}).keepCurrentPlanDigests(context.Background(), got)
	require.Equal(t, []string{current, "", ""}, []string{got[0].PlanDigest, got[1].PlanDigest, got[2].PlanDigest})

	for name, h := range map[string]*Handler{
		"read failed": {current: fakeCurrentPlans{err: errors.New("pg down")}},
		"not wired":   {},
	} {
		got := items()
		h.keepCurrentPlanDigests(context.Background(), got)
		require.Equal(t, []string{"", "", ""}, []string{got[0].PlanDigest, got[1].PlanDigest, got[2].PlanDigest}, name)
	}
}

type fakeCurrentPlans struct {
	entries []reasoncache.Entry
	err     error
}

func (f fakeCurrentPlans) PendingFor(context.Context, []string) ([]reasoncache.Entry, error) {
	return f.entries, f.err
}

// A pod replaced by a production database is new evidence though the radius
// kept its size.
func TestDecide_NewKindOfMember_Records(t *testing.T) {
	cache := newFakeCache()
	audit := &fakeAudit{}
	_, err := escalatingSvc(&countingReasoner{}, cache, pods("pod-a", "pod-b"), audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	database := namedBlast{members: []asset.Asset{{ID: "pod-c", Type: "k8s_pod"},
		{ID: "db-1", Type: "rds_instance", Tags: map[string]string{"env": "prod"}}}}
	_, err = escalatingSvc(&countingReasoner{}, cache, database, audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.Len(t, audit.events, 2)
}

// A member that turns production where it stands, no id moving, is new
// evidence and is logged.
func TestDecide_InPlaceKindChange_Records(t *testing.T) {
	cache := newFakeCache()
	audit := &fakeAudit{}
	_, err := escalatingSvc(&countingReasoner{}, cache, pods("pod-a"), audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	prod := namedBlast{members: []asset.Asset{{ID: "pod-a", Type: "k8s_pod", Tags: map[string]string{"env": "prod"}}}}
	_, err = escalatingSvc(&countingReasoner{}, cache, prod, audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.Len(t, audit.events, 2)
}

// Exposure written as an edge property (a bucket public by policy) is part of
// what a member is: a replacement that its edges claim public is new evidence.
func TestDecide_EdgeExposureIsEvidence(t *testing.T) {
	cache := newFakeCache()
	audit := &fakeAudit{}
	_, err := escalatingSvc(&countingReasoner{}, cache, pods("pod-a"), audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	exposed := gatedSvc(policy.Decision{Escalate: true}, &countingReasoner{}, cache, pods("pod-b"), audit, nil).
		WithMemberFacts(fakeMemberFacts{claims: map[string]string{"pod-b": asset.PublicAccessConfirmed}})
	_, err = exposed.Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.Len(t, audit.events, 2)
}

// Members whose kind cannot be read (the walk's rows, their exposure, a stale
// exposure sweep, or no member reads wired at all) count by id, so a replaced member is new
// evidence rather than assumed to be like the one before.
func TestDecide_UnreadMemberFacts_NoDedupeAcrossIDs(t *testing.T) {
	for name, svc := range map[string]func(namedBlast, *fakeAudit, ReasoningCache) *Service{
		"walk rows unread": func(b namedBlast, a *fakeAudit, c ReasoningCache) *Service {
			b.unread = true
			return escalatingSvc(&countingReasoner{}, c, b, a, nil)
		},
		"exposure unread": func(b namedBlast, a *fakeAudit, c ReasoningCache) *Service {
			return escalatingSvc(&countingReasoner{}, c, b, a, nil).WithMemberFacts(fakeMemberFacts{err: errors.New("clickhouse: timeout")})
		},
		"exposure sweep stale": func(b namedBlast, a *fakeAudit, c ReasoningCache) *Service {
			b.members[0].Type = "s3_bucket"
			return escalatingSvc(&countingReasoner{}, c, b, a, nil).WithMemberFacts(fakeMemberFacts{stale: true})
		},
		"no member reads": func(b namedBlast, a *fakeAudit, c ReasoningCache) *Service {
			s := escalatingSvc(&countingReasoner{}, c, b, a, nil)
			s.memberFacts = nil
			return s
		},
	} {
		t.Run(name, func(t *testing.T) {
			cache, audit := newFakeCache(), &fakeAudit{}
			_, err := svc(pods("pod-a"), audit, cache).Decide(context.Background(), aFinding)
			require.NoError(t, err)
			_, err = svc(pods("pod-b"), audit, cache).Decide(context.Background(), aFinding)
			require.NoError(t, err)
			require.Len(t, audit.events, 2)
		})
	}
}

// Evidence that is not membership (another check) is a new decision even when
// the conclusion repeats.
func TestDecide_ChangedEvidence_SameConclusion_Records(t *testing.T) {
	cache := newFakeCache()
	rsn := &countingReasoner{}
	audit := &fakeAudit{}
	blast := pods("pod-a")

	_, err := escalatingSvc(rsn, cache, blast, audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	changed := aFinding
	changed.CheckID = "another-check"
	_, err = escalatingSvc(rsn, cache, blast, audit, nil).Decide(context.Background(), changed)
	require.NoError(t, err)
	require.Len(t, audit.events, 2, "new evidence is a new decision")
}

// An entry written before the evidence fingerprint existed matches no
// evidence: the first re-reason after the upgrade is logged once.
func TestDecide_PriorWithoutEvidenceFingerprint_Records(t *testing.T) {
	cache := newFakeCache()
	rsn := &countingReasoner{}
	audit := &fakeAudit{}

	_, err := escalatingSvc(rsn, cache, pods("pod-a"), audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	e := cache.entries[aFinding.ID]
	e.EvidenceFingerprint = ""
	cache.entries[aFinding.ID] = e
	_, err = escalatingSvc(rsn, cache, pods("pod-b"), audit, nil).Decide(context.Background(), aFinding)
	require.NoError(t, err)
	require.Len(t, audit.events, 2)
}

func TestBlastKinds(t *testing.T) {
	br := asset.BlastRadius{Assets: []asset.Asset{
		{ID: "seed", Type: "ec2_instance", Tags: map[string]string{"env": "prod"}},
		{ID: "pod-a", Type: "k8s_pod"},
		{ID: "db-1", Type: "rds_instance", Tags: map[string]string{"env": "prod"}},
		{ID: "lb-1", Type: "load_balancer", Metadata: map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}},
		{ID: "i-2", Type: "ec2_instance", PublicIP: "198.51.100.7"},
		{ID: "bucket-1", Type: "s3_bucket"},
	}}
	facts := memberFacts{exposureKnown: true, exposureFresh: true, exposure: map[string]string{"bucket-1": asset.PublicAccessConfirmed}}
	require.Equal(t, []string{
		"k8s_pod env=unknown",
		"rds_instance env=prod",
		"load_balancer env=unknown public=" + asset.PublicAccessPossible,
		"ec2_instance env=unknown public=ip",
		"s3_bucket env=unknown public=edge:" + asset.PublicAccessConfirmed,
	}, blastKinds(br, facts), "the seed is left out; environment and public access name the kind")

	require.Equal(t, []string{"id=pod-a", "id=db-1", "id=lb-1", "id=i-2", "id=bucket-1"}, blastKinds(br, memberFacts{}),
		"exposure unread: by id")
	br.MemberFactsUnread = true
	require.Equal(t, []string{"id=pod-a", "id=db-1", "id=lb-1", "id=i-2", "id=bucket-1"}, blastKinds(br, facts))
}

// A missing exposure claim is "not public" only behind a fresh exposure
// sweep: behind a stale one a member of a type the sweep evaluates counts by
// id, never as private. A claim is a claim either way.
func TestBlastKinds_StaleExposureIsUnknown(t *testing.T) {
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: "seed"}, {ID: "bucket-1", Type: "s3_bucket"}, {ID: "bucket-2", Type: "s3_bucket"}}}
	stale := memberFacts{exposureKnown: true, exposure: map[string]string{"bucket-2": asset.PublicAccessConfirmed}}
	require.Equal(t, []string{"id=bucket-1", "s3_bucket env=unknown public=edge:" + asset.PublicAccessConfirmed}, blastKinds(br, stale))
	stale.exposureFresh = true
	require.Equal(t, "s3_bucket env=unknown", blastKinds(br, stale)[0])
}

// A pod counts once per owning controller: a surge or a single-replica
// rollout runs one, then two, pods of one Deployment, and that is no new
// evidence. A bare pod, with no controller, still counts by itself.
func TestBlastKinds_PodsCountByController(t *testing.T) {
	pod := func(id, owner string) asset.Asset {
		a := asset.Asset{ID: id, Type: "k8s_pod", Region: "c1", Metadata: map[string]string{"namespace": "payments"}}
		if owner != "" {
			a.Metadata["owner_kind"], a.Metadata["owner_name"] = "Deployment", owner
		}
		return a
	}
	facts := memberFacts{exposureKnown: true, exposureFresh: true}
	in := func(pods ...asset.Asset) reasoncache.FingerprintInput {
		br := asset.BlastRadius{Assets: append([]asset.Asset{{ID: "seed", Type: "ec2_instance"}}, pods...)}
		return fingerprintInput(aFinding, br, ContextPack{}, facts)
	}
	one := in(pod("api-1", "api"))
	surge := in(pod("api-1", "api"), pod("api-2", "api"))
	require.Equal(t, reasoncache.EvidenceFingerprint(one), reasoncache.EvidenceFingerprint(surge), "1 to 2 pods of one Deployment")
	require.Equal(t, reasoncache.EvidenceFingerprint(one), reasoncache.EvidenceFingerprint(in(pod("api-3", "api"))), "a rollout")
	require.NotEqual(t, reasoncache.EvidenceFingerprint(one), reasoncache.EvidenceFingerprint(in(pod("api-1", "api"), pod("w-1", "worker"))),
		"another controller is new evidence")
	require.Equal(t, []string{"k8s_pod env=unknown controller=Deployment:c1/payments/api"},
		blastKinds(asset.BlastRadius{Assets: []asset.Asset{{ID: "seed"}, pod("api-1", "api"), pod("api-2", "api")}}, facts))
}

// The workloads running a package count by type, environment and public
// access, read from their rows: a rollout that replaces them is the same
// evidence, another kind of workload is not, and unread rows count by id.
func TestWorkloadKinds(t *testing.T) {
	pack := func(ids ...string) ContextPack {
		sc := &SupplyChainPath{}
		for _, id := range ids {
			sc.Workloads = append(sc.Workloads, WorkloadSummary{ID: id, Type: "k8s_pod"})
		}
		return ContextPack{Finding: finding.Finding{ID: "f"}, SupplyChain: sc}
	}
	prodRows := func(ids ...string) memberFacts {
		f := memberFacts{exposureKnown: true, exposureFresh: true, workloadsKnown: true, workloads: map[string]asset.Asset{}}
		for _, id := range ids {
			f.workloads[id] = asset.Asset{ID: id, Type: "k8s_pod", Tags: map[string]string{"env": "prod"}}
		}
		return f
	}
	require.Equal(t, []string{"k8s_pod env=prod"}, workloadKinds(pack("w1"), prodRows("w1")))
	in := func(p ContextPack, f memberFacts) reasoncache.FingerprintInput {
		return fingerprintInput(finding.Finding{ID: "f"}, asset.BlastRadius{}, p, f)
	}
	a, b := in(pack("w1"), prodRows("w1")), in(pack("w2"), prodRows("w2"))
	require.NotEqual(t, reasoncache.Fingerprint(a), reasoncache.Fingerprint(b))
	require.Equal(t, reasoncache.EvidenceFingerprint(a), reasoncache.EvidenceFingerprint(b), "a replaced workload is the same evidence")

	public := prodRows("w2")
	public.exposure = map[string]string{"w2": asset.PublicAccessConfirmed}
	require.NotEqual(t, reasoncache.EvidenceFingerprint(a), reasoncache.EvidenceFingerprint(in(pack("w2"), public)), "a public one is not")
	// A fresh exposure sweep, so only the unread input keeps each workload by id.
	require.Equal(t, []string{"id=w1"}, workloadKinds(pack("w1"), memberFacts{exposureKnown: true, exposureFresh: true}), "rows unread: by id")
	require.Equal(t, []string{"id=w1"}, workloadKinds(pack("w1"), memberFacts{workloadsKnown: true, exposureFresh: true,
		workloads: prodRows("w1").workloads}), "exposure unread: by id")
}

// The suppressed-by-verdict path moves the reasoning time on a fresh reason,
// as Decide does, so an entry past maxCacheAge is not reasoned again on every
// sweep.
func TestDecideSuppressed_MovesTheReasoningTime(t *testing.T) {
	cache := newFakeCache()
	audit := &fakeAudit{}
	rsn := &countingReasoner{}
	f := finding.Finding{ID: "f1", CheckID: "aws-s3-public-bucket", ResourceID: "i-1", ResourceType: "s3_bucket"}
	svc := func(at time.Time) *Service {
		s := NewService(rsn, fakeGate{decision: policy.Decision{NeedsApproval: true}}, fakeConfidence{band: memory.BandHigh},
			pods("pod-a"), audit, cache, nil, nil).WithPatternVerdicts(&fakePatternVerdicts{verdict: patternVerdictDenied, found: true})
		s.now = func() time.Time { return at }
		return s
	}
	start := time.Unix(1000, 0).UTC()
	d, err := svc(start).Decide(context.Background(), f)
	require.NoError(t, err)
	require.Equal(t, OutcomeSuppressedByVerdict, d.Outcome)

	aged := start.Add(maxCacheAge + time.Hour)
	_, err = svc(aged).Decide(context.Background(), f)
	require.NoError(t, err)
	require.Len(t, audit.events, 1)
	require.Equal(t, aged, cache.entries[f.ID].DecidedAt, "a fresh reason moves the reasoning time")

	_, err = svc(aged.Add(time.Hour)).Decide(context.Background(), f)
	require.NoError(t, err)
	require.Equal(t, 2, rsn.n, "the next sweep reuses the plan instead of reasoning again")
}

func containsConcern(concerns []string, part string) bool {
	for _, c := range concerns {
		if strings.Contains(c, part) {
			return true
		}
	}
	return false
}

// recordingNotifier keeps each notified decision.
type recordingNotifier struct{ decisions []Decision }

func (r *recordingNotifier) Notify(_ context.Context, _ finding.Finding, d Decision, _ ContextPack) error {
	r.decisions = append(r.decisions, d)
	return nil
}
