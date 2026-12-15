package note

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func TestAttestedAt(t *testing.T) {
	at := testNow.Add(-day)
	cases := []struct {
		name string
		n    Note
		want time.Time
	}{
		{"a person's claim is attested when declared", Note{Status: StatusConfirmed, AuthorKind: AuthorPerson, CreatedAt: at}, at},
		{"an accepted proposal is attested when accepted", Note{Status: StatusConfirmed, AuthorKind: AuthorAgent, CreatedAt: at.Add(-day), ConfirmedAt: at}, at},
		{"a proposal is never attested", Note{Status: StatusProposed, AuthorKind: AuthorAgent, CreatedAt: at, ConfirmedAt: at}, time.Time{}},
		{"an agent's confirmed row without a confirmation is not attested", Note{Status: StatusConfirmed, AuthorKind: AuthorAgent, CreatedAt: at}, time.Time{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { require.Equal(t, tc.want, tc.n.AttestedAt()) })
	}
}

func TestOutcomeEligible(t *testing.T) {
	base := Note{
		Status: StatusConfirmed, AuthorKind: AuthorPerson, CreatedAt: testNow.Add(-day),
		SubjectKind: SubjectAsset, SubjectID: "a-1", Relation: RelationDeploysFrom,
	}
	require.True(t, OutcomeEligible(base))
	mod := base
	mod.Relation = RelationModuleSource
	require.True(t, OutcomeEligible(mod))
	for name, f := range map[string]func(*Note){
		"an account claim":    func(n *Note) { n.SubjectKind = SubjectAccount },
		"an estate claim":     func(n *Note) { n.SubjectKind = SubjectEstate },
		"a team claim":        func(n *Note) { n.Relation = RelationAccountableTeam },
		"a runbook":           func(n *Note) { n.Relation = RelationRunbook },
		"a proposal":          func(n *Note) { n.Status, n.AuthorKind = StatusProposed, AuthorAgent },
		"an unattested claim": func(n *Note) { n.AuthorKind = AuthorAgent },
	} {
		t.Run(name, func(t *testing.T) {
			n := base
			f(&n)
			require.False(t, OutcomeEligible(n))
		})
	}
}

func TestOutcomeFixedAt(t *testing.T) {
	n := Note{Status: StatusConfirmed, AuthorKind: AuthorPerson, CreatedAt: testNow.Add(-10 * day)}
	fixed := func(at time.Time, reason finding.ResolutionReason) finding.Finding {
		return finding.Finding{ResolvedAt: at, ResolutionReason: reason}
	}
	got, ok := OutcomeFixedAt(n, []finding.Finding{
		fixed(testNow.Add(-5*day), finding.ReasonFixed), fixed(testNow.Add(-2*day), finding.ReasonFixed), fixed(testNow.Add(-day), finding.ReasonResourceGone),
	}, testNow)
	require.True(t, ok)
	require.Equal(t, testNow.Add(-2*day), got, "the newest fix, not the newest resolution")

	_, ok = OutcomeFixedAt(n, []finding.Finding{fixed(testNow.Add(-day), finding.ReasonResourceGone)}, testNow)
	require.False(t, ok, "a finding resolved by deletion does not count")
	n.SubjectID = "a-1"
	_, ok = OutcomeFixedAt(n, []finding.Finding{{ResourceID: "a-other", ResolvedAt: testNow.Add(-day), ResolutionReason: finding.ReasonFixed}}, testNow)
	require.False(t, ok, "a finding on another resource does not count")
	_, ok = OutcomeFixedAt(n, []finding.Finding{{ResourceID: "a-1", ResolvedAt: testNow.Add(-day), ResolutionReason: finding.ReasonFixed}}, testNow)
	require.True(t, ok)
	_, ok = OutcomeFixedAt(n, []finding.Finding{fixed(testNow.Add(-11*day), finding.ReasonFixed)}, testNow)
	require.False(t, ok, "a fix before the attestation does not count")
}

func TestRecordOutcome(t *testing.T) {
	newRig := func(mod func(*Note)) (*Service, *fakeRepo, Note) {
		repo := newFakeRepo()
		svc, _ := clockedService(repo)
		n := seedClaim(t, repo, "00000000-0000-0000-0000-000000000001", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/infra"}`)
		n.CreatedAt = testNow.Add(-10 * day)
		if mod != nil {
			mod(&n)
		}
		repo.rows[n.ID] = n
		return svc, repo, n
	}
	fixedAt := testNow.Add(-day)

	t.Run("verify_by moves out 90 days and the fix is recorded", func(t *testing.T) {
		svc, repo, n := newRig(func(n *Note) { n.ExpiresAt = testNow.Add(365 * day) })
		require.NoError(t, svc.RecordOutcome(context.Background(), n, fixedAt))
		got := repo.rows[n.ID]
		require.Equal(t, fixedAt, got.VerifiedByOutcomeAt)
		require.Equal(t, n.VerifyBy.Add(OutcomeVerifyExtension), got.VerifyBy)
		require.Equal(t, StatusConfirmed, got.Status, "the status never changes")
	})
	t.Run("never past the expiry", func(t *testing.T) {
		svc, repo, n := newRig(func(n *Note) { n.ExpiresAt = testNow.Add(40 * day) })
		require.NoError(t, svc.RecordOutcome(context.Background(), n, fixedAt))
		require.Equal(t, testNow.Add(40*day), repo.rows[n.ID].VerifyBy)
	})
	t.Run("an overdue claim is extended from now, not from its lapsed date", func(t *testing.T) {
		svc, repo, n := newRig(func(n *Note) { n.VerifyBy = testNow.Add(-30 * day); n.ExpiresAt = testNow.Add(365 * day) })
		require.NoError(t, svc.RecordOutcome(context.Background(), n, fixedAt))
		require.Equal(t, testNow.Add(OutcomeVerifyExtension), repo.rows[n.ID].VerifyBy)
	})
	t.Run("the same fix is taken once", func(t *testing.T) {
		svc, repo, n := newRig(nil)
		require.NoError(t, svc.RecordOutcome(context.Background(), n, fixedAt))
		once := repo.rows[n.ID]
		require.NoError(t, svc.RecordOutcome(context.Background(), once, fixedAt))
		require.NoError(t, svc.RecordOutcome(context.Background(), once, fixedAt.Add(-time.Hour)))
		require.Equal(t, once, repo.rows[n.ID], "a rerun cannot keep extending verify_by")
	})
	t.Run("a proposal is never verified", func(t *testing.T) {
		svc, repo, n := newRig(func(n *Note) { n.Status, n.AuthorKind = StatusProposed, AuthorAgent })
		require.NoError(t, svc.RecordOutcome(context.Background(), n, fixedAt))
		require.True(t, repo.rows[n.ID].VerifiedByOutcomeAt.IsZero())
	})
	t.Run("an unattested claim is never verified", func(t *testing.T) {
		svc, repo, n := newRig(func(n *Note) { n.AuthorKind = AuthorAgent })
		require.NoError(t, svc.RecordOutcome(context.Background(), n, fixedAt))
		require.True(t, repo.rows[n.ID].VerifiedByOutcomeAt.IsZero())
	})
}

func TestKnowledgeItem_ServesVerifiedByOutcome(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	n := seedClaim(t, repo, "c-1", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/infra"}`)
	freshCheck(repo, "c-1", time.Minute)

	k, err := svc.KnowledgeFor(context.Background(), "a-1", "", nil)
	require.NoError(t, err)
	require.Nil(t, k.Claims[0].VerifiedByOutcome, "no fix, no field")

	n.VerifiedByOutcomeAt = testNow.Add(-day)
	repo.rows[n.ID] = n
	k, err = svc.KnowledgeFor(context.Background(), "a-1", "", nil)
	require.NoError(t, err)
	require.NotNil(t, k.Claims[0].VerifiedByOutcome)
	require.Equal(t, testNow.Add(-day), *k.Claims[0].VerifiedByOutcome)
	require.Equal(t, UseAnswer, k.Claims[0].Use, "the fix does not change how far to rely on it")
}
