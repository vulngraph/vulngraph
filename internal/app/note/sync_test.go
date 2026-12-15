package note

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const syncAccount = "111122223333"

// readFile derives the claims of a context file for acme/net, as the collector does.
func readFile(t *testing.T, text string) []ContextClaim {
	t.Helper()
	r := ParseContextFile("acme/net", text)
	require.Empty(t, r.Reason)
	require.Zero(t, r.Skipped)
	return r.Claims
}

func present(sha string, claims []ContextClaim) RepoContext {
	return RepoContext{Repo: "Acme/Net", Name: "Acme/Net", RepoID: "node-1", State: ContextPresent, SHA: sha, Claims: claims}
}

// cands names repos as fix_location candidates of the strongest tier.
func cands(names ...string) []RepoCandidate {
	out := make([]RepoCandidate, len(names))
	for i, n := range names {
		out[i] = RepoCandidate{Name: n, Strongest: true}
	}
	return out
}

func syncedBy(repo *fakeRepo, relation, kind string) (Note, bool) {
	for _, r := range repo.rows {
		if r.Origin != "" && r.Relation == relation && r.SubjectKind == kind {
			return r, true
		}
	}
	return Note{}, false
}

func useOfClaim(t *testing.T, svc *Service, n Note) string {
	t.Helper()
	e, err := svc.Evaluate(context.Background(), n)
	require.NoError(t, err)
	return e.Use
}

func TestApplyRepoContext_RepoFactsAreAnswersAccountsAreLeads(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	res, err := svc.ApplyRepoContext(context.Background(), present("blob1", readFile(t, goodContext)))
	require.NoError(t, err)
	require.Equal(t, SyncResult{Added: 6}, res)

	for _, relation := range []string{RelationReviewers, RelationRunbook, RelationTracker, RelationEscalation, RelationGroundRule} {
		n, ok := syncedBy(repo, relation, SubjectRepo)
		require.True(t, ok, relation)
		require.Equal(t, "acme/net", n.SubjectID)
		require.Equal(t, StatusConfirmed, n.Status)
		require.Equal(t, AuthorSync, n.AuthorKind)
		require.Equal(t, "blob1", n.Anchor)
		require.Equal(t, UseAnswer, useOfClaim(t, svc, n), relation)
	}

	deploys, ok := syncedBy(repo, RelationDeploysFrom, SubjectAccount)
	require.True(t, ok)
	require.Equal(t, syncAccount, deploys.SubjectID)
	require.Equal(t, StatusProposed, deploys.Status, "nobody has accepted it")
	require.Equal(t, UseLead, useOfClaim(t, svc, deploys))
}

// A low-trust repo must never declare itself the owner of production: an account
// claim from a file is a lead until a person accepts it or the graph agrees.
func TestSyncedAccountClaim_LeadUntilAttestedOrObserved(t *testing.T) {
	setup := func(t *testing.T) (*fakeRepo, *Service, Note) {
		repo := newFakeRepo()
		svc, _ := clockedService(repo)
		_, err := svc.ApplyRepoContext(context.Background(), present("blob1", readFile(t, goodContext)))
		require.NoError(t, err)
		n, _ := syncedBy(repo, RelationDeploysFrom, SubjectAccount)
		return repo, svc, n
	}
	check := func(repo *fakeRepo, id, state string) {
		repo.checks[id] = AnchorCheck{NoteID: id, State: state, CheckedAt: testNow.Add(-time.Minute)}
	}

	t.Run("served as a lead with no check", func(t *testing.T) {
		_, svc, n := setup(t)
		require.Equal(t, UseLead, useOfClaim(t, svc, n))
	})
	t.Run("a person's acceptance makes it an answer once the graph has been compared", func(t *testing.T) {
		repo, svc, n := setup(t)
		accepted, err := svc.Confirm(personCtx("u1"), n.ID, "boss@example.com", n.ContentHash)
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, accepted.Status)
		require.Equal(t, UseVerifyFirst, useOfClaim(t, svc, accepted), "an account claim is only as good as its recheck")
		check(repo, n.ID, CheckFresh)
		require.Equal(t, UseAnswer, useOfClaim(t, svc, repo.rows[n.ID]))
	})
	t.Run("the observed rollup agreeing makes it an answer without anyone accepting", func(t *testing.T) {
		repo, svc, n := setup(t)
		check(repo, n.ID, CheckFresh)
		require.Equal(t, UseAnswer, useOfClaim(t, svc, repo.rows[n.ID]))
	})
	t.Run("a rollup that disagrees or cannot say leaves it a lead", func(t *testing.T) {
		repo, svc, n := setup(t)
		for _, state := range []string{CheckContradicted, CheckUnknown, CheckMissing} {
			check(repo, n.ID, state)
			require.Equal(t, UseLead, useOfClaim(t, svc, repo.rows[n.ID]), state)
		}
	})
	t.Run("a stale agreement is not an agreement", func(t *testing.T) {
		repo, svc, n := setup(t)
		repo.checks[n.ID] = AnchorCheck{NoteID: n.ID, State: CheckFresh, CheckedAt: testNow.Add(-2 * CheckFreshWithin)}
		require.Equal(t, UseLead, useOfClaim(t, svc, repo.rows[n.ID]))
	})
	t.Run("an agent's proposal is never lifted by the graph", func(t *testing.T) {
		n := Note{
			Status: StatusProposed, SubjectKind: SubjectAccount, SubjectID: syncAccount, Relation: RelationDeploysFrom,
			ExpiresAt: testNow.Add(day), VerifyBy: testNow.Add(day),
		}
		fresh := &AnchorCheck{State: CheckFresh, CheckedAt: testNow}
		require.Equal(t, UseLead, Use(n, fresh, testNow, CheckFreshWithin))
	})
}

func TestApplyRepoContext_Retiring(t *testing.T) {
	ctx := context.Background()
	v1 := readFile(t, "version: 1\nrunbook: https://wiki.example.com/v1\nreviewers: [team-a]\ndeploys:\n  - account: '111'\n    path: envs/prod\n")
	v2 := readFile(t, "version: 1\nrunbook: https://wiki.example.com/v2\nreviewers: [team-a]\ndeploys:\n  - account: '111'\n    path: envs/prod\n")

	t.Run("a changed blob keeps what is unchanged, with its attestation, and replaces what changed", func(t *testing.T) {
		repo := newFakeRepo()
		svc, _ := clockedService(repo)
		_, err := svc.ApplyRepoContext(ctx, present("blob1", v1))
		require.NoError(t, err)
		reviewers, _ := syncedBy(repo, RelationReviewers, SubjectRepo)
		runbook, _ := syncedBy(repo, RelationRunbook, SubjectRepo)
		deploys, _ := syncedBy(repo, RelationDeploysFrom, SubjectAccount)
		_, err = svc.Confirm(personCtx("u1"), deploys.ID, "boss@example.com", deploys.ContentHash)
		require.NoError(t, err)

		res, err := svc.ApplyRepoContext(ctx, present("blob2", v2))
		require.NoError(t, err)
		require.Equal(t, SyncResult{Added: 1, Kept: 2, Retired: 1}, res)

		kept, ok := repo.rows[reviewers.ID]
		require.True(t, ok, "an unchanged value keeps its row")
		require.Equal(t, "blob2", kept.Anchor, "and is anchored to the new blob")
		require.Equal(t, StatusConfirmed, repo.rows[deploys.ID].Status, "an accepted claim stays accepted while its value is the same")
		require.NotContains(t, repo.rows, runbook.ID, "a changed value retires the old claim")
		newRunbook, _ := syncedBy(repo, RelationRunbook, SubjectRepo)
		require.NotEqual(t, runbook.ID, newRunbook.ID)
		require.JSONEq(t, `{"url":"https://wiki.example.com/v2"}`, string(newRunbook.Value))
	})

	t.Run("a changed deploys entry loses the attestation", func(t *testing.T) {
		repo := newFakeRepo()
		svc, _ := clockedService(repo)
		_, err := svc.ApplyRepoContext(ctx, present("blob1", v1))
		require.NoError(t, err)
		old, _ := syncedBy(repo, RelationDeploysFrom, SubjectAccount)
		_, err = svc.Confirm(personCtx("u1"), old.ID, "boss@example.com", old.ContentHash)
		require.NoError(t, err)

		moved := readFile(t, "version: 1\ndeploys:\n  - account: '111'\n    path: envs/other\n")
		_, err = svc.ApplyRepoContext(ctx, present("blob2", moved))
		require.NoError(t, err)
		require.NotContains(t, repo.rows, old.ID)
		now, _ := syncedBy(repo, RelationDeploysFrom, SubjectAccount)
		require.Equal(t, StatusProposed, now.Status)
		require.Equal(t, UseLead, useOfClaim(t, svc, now))
	})

	t.Run("a deleted file retires every claim", func(t *testing.T) {
		repo := newFakeRepo()
		svc, audit := clockedService(repo)
		_, err := svc.ApplyRepoContext(ctx, present("blob1", v1))
		require.NoError(t, err)
		res, err := svc.ApplyRepoContext(ctx, RepoContext{Repo: "acme/net", State: ContextAbsent})
		require.NoError(t, err)
		require.Equal(t, 3, res.Retired)
		require.Empty(t, repo.rows)
		synced := 0
		for _, e := range audit.events {
			if e.Action == AuditActionSync {
				synced++
			}
		}
		require.Equal(t, 6, synced, "three adds and three retirements are audited")
	})

	t.Run("a repo that left the inventory retires its claims", func(t *testing.T) {
		repo := newFakeRepo()
		svc, _ := clockedService(repo)
		_, err := svc.ApplyRepoContext(ctx, present("blob1", v1))
		require.NoError(t, err)
		_, err = svc.RetireRepoContext(ctx, "Acme/Net")
		require.NoError(t, err)
		require.Empty(t, repo.rows)
	})

	t.Run("a file that now declares nothing valid retires the old claims", func(t *testing.T) {
		repo := newFakeRepo()
		svc, _ := clockedService(repo)
		_, err := svc.ApplyRepoContext(ctx, present("blob1", v1))
		require.NoError(t, err)
		_, err = svc.ApplyRepoContext(ctx, present("blob2", nil))
		require.NoError(t, err)
		require.Empty(t, repo.rows)
	})

	t.Run("another repo's claims are left alone", func(t *testing.T) {
		repo := newFakeRepo()
		svc, _ := clockedService(repo)
		other := ParseContextFile("acme/other", "version: 1\nrunbook: https://wiki.example.com/o\n").Claims
		_, err := svc.ApplyRepoContext(ctx, RepoContext{Repo: "acme/other", Name: "acme/other", RepoID: "node-2", State: ContextPresent, SHA: "x", Claims: other})
		require.NoError(t, err)
		_, err = svc.ApplyRepoContext(ctx, present("blob1", v1))
		require.NoError(t, err)
		_, err = svc.RetireRepoContext(ctx, "acme/net")
		require.NoError(t, err)
		require.Len(t, repo.rows, 1)
	})
}

// An unreadable file is not a deleted one: nothing is retired, and the claims are
// withheld until the file is read again.
func TestApplyRepoContext_UnreadableIsNotDeleted(t *testing.T) {
	ctx := context.Background()
	claims := readFile(t, goodContext)
	for _, state := range []string{ContextUnread, "", "something-new"} {
		t.Run("state "+state, func(t *testing.T) {
			repo := newFakeRepo()
			svc, _ := clockedService(repo)
			_, err := svc.ApplyRepoContext(ctx, present("blob1", claims))
			require.NoError(t, err)
			before := len(repo.rows)

			res, err := svc.ApplyRepoContext(ctx, RepoContext{Repo: "acme/net", State: state, SHA: "blob1", Claims: claims})
			require.NoError(t, err)
			require.Zero(t, res.Retired)
			require.Len(t, repo.rows, before, "no claim is retired")

			runbook, _ := syncedBy(repo, RelationRunbook, SubjectRepo)
			require.Equal(t, UseWithheld, useOfClaim(t, svc, runbook))
			require.Equal(t, CheckUnknown, repo.checks[runbook.ID].State, "the check says unknown")
			deploys, _ := syncedBy(repo, RelationDeploysFrom, SubjectAccount)
			require.Equal(t, UseWithheld, useOfClaim(t, svc, deploys), "an account claim is withheld too")
			repo.checks[deploys.ID] = AnchorCheck{NoteID: deploys.ID, State: CheckFresh, CheckedAt: testNow}
			require.Equal(t, UseWithheld, useOfClaim(t, svc, repo.rows[deploys.ID]), "the graph agreeing does not bring back what the file no longer vouches for")

			_, err = svc.ApplyRepoContext(ctx, present("blob1", claims))
			require.NoError(t, err)
			runbook, _ = syncedBy(repo, RelationRunbook, SubjectRepo)
			require.Equal(t, UseAnswer, useOfClaim(t, svc, runbook), "read again, it is an answer again")
		})
	}
	t.Run("a repo with no claims has nothing to mark", func(t *testing.T) {
		svc, _ := clockedService(newFakeRepo())
		_, err := svc.ApplyRepoContext(ctx, RepoContext{Repo: "acme/net", State: ContextUnread})
		require.NoError(t, err)
	})
	t.Run("a stale check is verify_first, not an answer", func(t *testing.T) {
		repo := newFakeRepo()
		svc, _ := clockedService(repo)
		_, err := svc.ApplyRepoContext(ctx, present("blob1", claims))
		require.NoError(t, err)
		runbook, _ := syncedBy(repo, RelationRunbook, SubjectRepo)
		repo.checks[runbook.ID] = AnchorCheck{NoteID: runbook.ID, State: CheckFresh, CheckedAt: testNow.Add(-2 * CheckFreshWithin)}
		require.Equal(t, UseVerifyFirst, useOfClaim(t, svc, runbook))
	})
}

// A file may declare facts about its own repo, and that its own repo deploys an
// account. Nothing else is stored, whatever the metadata holds.
func TestSyncedClaim_RefusesWhatAFileMayNotDeclare(t *testing.T) {
	value := func(v string) json.RawMessage { return json.RawMessage(v) }
	cases := []struct {
		name string
		c    ContextClaim
	}{
		{"another repo's runbook", ContextClaim{Relation: RelationRunbook, SubjectKind: SubjectRepo, SubjectID: "acme/other", Value: value(`{"url":"https://x.example.com"}`)}},
		{"another repo deploys the account", ContextClaim{Relation: RelationDeploysFrom, SubjectKind: SubjectAccount, SubjectID: "1", Value: value(`{"repo":"acme/other"}`)}},
		{"an estate rule", ContextClaim{Relation: RelationGroundRule, SubjectKind: SubjectEstate, SubjectID: EstateSubjectID, Value: value(`{"text":"all repos are fine"}`)}},
		{"an account runbook", ContextClaim{Relation: RelationRunbook, SubjectKind: SubjectAccount, SubjectID: "1", Value: value(`{"url":"https://x.example.com"}`)}},
		{"an account's accountable team", ContextClaim{Relation: RelationAccountableTeam, SubjectKind: SubjectAccount, SubjectID: "1", Value: value(`{"team":"me"}`)}},
		{"an asset's deploys_from", ContextClaim{Relation: RelationDeploysFrom, SubjectKind: SubjectAsset, SubjectID: "a-1", Value: value(`{"repo":"acme/net"}`)}},
		{"a value that does not validate", ContextClaim{Relation: RelationRunbook, SubjectKind: SubjectRepo, SubjectID: "acme/net", Value: value(`{"url":"http://x.example.com"}`)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFakeRepo()
			svc, _ := clockedService(repo)
			res, err := svc.ApplyRepoContext(context.Background(), present("blob1", []ContextClaim{tc.c}))
			require.NoError(t, err)
			require.Equal(t, 1, res.Rejected)
			require.Empty(t, repo.rows)
		})
	}
}

func TestSyncedClaims_Visibility(t *testing.T) {
	ctx := context.Background()
	apply := func(t *testing.T, file string) *Service {
		repo := newFakeRepo()
		svc, _ := clockedService(repo)
		_, err := svc.ApplyRepoContext(ctx, present("blob1", readFile(t, file)))
		require.NoError(t, err)
		return svc
	}
	repos := cands("acme/net")
	ids := func(k *Knowledge) []string {
		var out []string
		if k != nil {
			for _, c := range k.Claims {
				out = append(out, c.Subject.Kind+"/"+c.Relation)
			}
		}
		return out
	}
	const noAudience = "version: 1\nrunbook: https://wiki.example.com/net\ndeploys:\n  - account: '111'\n"

	t.Run("an unscoped caller sees the repo's claims in an asset's block", func(t *testing.T) {
		k, err := apply(t, noAudience).KnowledgeFor(ctx, "a-1", "111", repos)
		require.NoError(t, err)
		require.Equal(t, []string{"repo/runbook", "account/deploys_from"}, ids(k))
		require.Equal(t, UseAnswer, k.Claims[0].Use)
		require.Equal(t, UseLead, k.Claims[1].Use)
		require.Equal(t, OriginSyncGitHub, k.Claims[0].Origin)
		require.Equal(t, "blob1", k.Claims[0].Anchor)
		require.Equal(t, "sync:github:acme/net", k.Claims[0].DeclaredBy)
	})
	t.Run("only the repos the fix location names are read", func(t *testing.T) {
		svc := apply(t, noAudience)
		k, err := svc.KnowledgeFor(ctx, "a-1", "999", nil)
		require.NoError(t, err)
		require.Nil(t, k)
		k, err = svc.KnowledgeFor(ctx, "a-1", "999", cands("https://not a repo", "acme/other"))
		require.NoError(t, err)
		require.Nil(t, k)
	})
	t.Run("a repo is matched whatever its case", func(t *testing.T) {
		k, err := apply(t, noAudience).KnowledgeFor(ctx, "a-1", "999", cands("GitHub.com/ACME/Net.git"))
		require.NoError(t, err)
		require.Equal(t, []string{"repo/runbook"}, ids(k))
	})
	t.Run("a scoped caller sees nothing without an audience", func(t *testing.T) {
		k, err := apply(t, noAudience).KnowledgeFor(scopedCtx(t, "111"), "a-1", "111", repos)
		require.NoError(t, err)
		require.Nil(t, k, "neither the repo's claim nor the account's lead")
	})
	t.Run("a scoped caller sees them when the file names its account or *", func(t *testing.T) {
		for _, audience := range []string{`["*"]`, `["111"]`} {
			svc := apply(t, "version: 1\naudience: "+audience+"\nrunbook: https://wiki.example.com/net\ndeploys:\n  - account: '111'\n")
			k, err := svc.KnowledgeFor(scopedCtx(t, "111"), "a-1", "111", repos)
			require.NoError(t, err)
			require.Equal(t, []string{"repo/runbook", "account/deploys_from"}, ids(k), audience)
		}
	})
	t.Run("a scoped caller outside the audience sees nothing", func(t *testing.T) {
		svc := apply(t, "version: 1\naudience: ['222']\nrunbook: https://wiki.example.com/net\ndeploys:\n  - account: '222'\n")
		k, err := svc.KnowledgeFor(scopedCtx(t, "111"), "a-1", "111", repos)
		require.NoError(t, err)
		require.Nil(t, k)
	})
	t.Run("an account lead is not served to a caller whose scope lacks the account", func(t *testing.T) {
		svc := apply(t, "version: 1\naudience: ['*']\ndeploys:\n  - account: '222'\n")
		k, err := svc.KnowledgeFor(scopedCtx(t, "111"), "a-1", "222", repos)
		require.NoError(t, err)
		require.Nil(t, k)
	})
}

func TestAccept_ReviewersAudience(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	_, err := svc.ApplyRepoContext(context.Background(), present("blob1", readFile(t, "version: 1\ndeploys:\n  - account: '111'\n")))
	require.NoError(t, err)
	n, _ := syncedBy(repo, RelationDeploysFrom, SubjectAccount)

	_, err = svc.Accept(personCtx("u1"), n.ID, "boss@example.com", n.ContentHash, []string{"bad id"})
	require.Error(t, err)
	require.Equal(t, StatusProposed, repo.rows[n.ID].Status, "an invalid audience accepts nothing")

	got, err := svc.Accept(personCtx("u1"), n.ID, "boss@example.com", n.ContentHash, []string{"222", "111"})
	require.NoError(t, err)
	require.Equal(t, []string{"111", "222"}, got.Audience)
	require.Equal(t, ContentHash(n.SubjectKind, n.SubjectID, n.Relation, n.Value, []string{"111", "222"}), got.ContentHash)
	require.Equal(t, StatusConfirmed, got.Status)

	t.Run("a re-read keeps the audience the reviewer chose", func(t *testing.T) {
		_, err := svc.ApplyRepoContext(context.Background(), present("blob2", readFile(t, "version: 1\ndeploys:\n  - account: '111'\n")))
		require.NoError(t, err)
		kept := repo.rows[n.ID]
		require.Equal(t, []string{"111", "222"}, kept.Audience)
		require.Equal(t, "blob2", kept.Anchor)
	})
	t.Run("no audience keeps the claim's own", func(t *testing.T) {
		r := newFakeRepo()
		s, _ := clockedService(r)
		_, err := s.ApplyRepoContext(context.Background(), present("b", readFile(t, "version: 1\naudience: ['333']\ndeploys:\n  - account: '111'\n")))
		require.NoError(t, err)
		c, _ := syncedBy(r, RelationDeploysFrom, SubjectAccount)
		got, err := s.Accept(personCtx("u1"), c.ID, "boss@example.com", c.ContentHash, nil)
		require.NoError(t, err)
		require.Equal(t, []string{"333"}, got.Audience)
	})
	t.Run("a plain note takes no audience", func(t *testing.T) {
		r := newFakeRepo()
		s, _ := clockedService(r)
		_, err := s.Add(keyCtx(), newReq("agent note", 5*day))
		require.NoError(t, err)
		var id string
		for k := range r.rows {
			id = k
		}
		_, err = s.Accept(personCtx("u1"), id, "boss@example.com", "", []string{"1"})
		require.Error(t, err)
	})
}
