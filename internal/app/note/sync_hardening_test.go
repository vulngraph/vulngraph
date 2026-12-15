package note

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

const hardenedFile = "version: 1\nrunbook: https://wiki.example.com/net\nreviewers: [team-a]\ndeploys:\n  - account: '111'\n"

func applyAs(t *testing.T, svc *Service, id, sha string, file string) SyncResult {
	t.Helper()
	res, err := svc.ApplyRepoContext(context.Background(), RepoContext{
		Repo: "acme/net", Name: "Acme/Net", RepoID: id, State: ContextPresent, SHA: sha, Claims: readFile(t, file),
	})
	require.NoError(t, err)
	return res
}

// A repo deleted and created again under the same name is another repo: it does not
// inherit the acceptance of the one before, and what it declares is a lead to review.
func TestApplyRepoContext_ARecreatedRepoInheritsNothing(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	applyAs(t, svc, "node-old", "blob1", hardenedFile)
	deploys, _ := syncedBy(repo, RelationDeploysFrom, SubjectAccount)
	_, err := svc.Confirm(personCtx("u1"), deploys.ID, "boss@example.com", deploys.ContentHash)
	require.NoError(t, err)
	require.Equal(t, UseAnswer, useOfClaim(t, svc, mustSyncedBy(t, repo, RelationRunbook, SubjectRepo)))

	res := applyAs(t, svc, "node-new", "blob9", hardenedFile)
	require.Equal(t, SyncResult{Added: 3, Retired: 3}, res)
	require.NotContains(t, repo.rows, deploys.ID, "the acceptance is gone with the row")
	for _, n := range repo.rows {
		require.Equal(t, "node-new", n.OriginRefID)
		require.Equal(t, StatusProposed, n.Status, "%s: everything the new repo says waits for a person", n.Relation)
		require.Equal(t, UseLead, useOfClaim(t, svc, n))
	}

	t.Run("a file that was read for a repo that cannot be identified is unread", func(t *testing.T) {
		res, err := svc.ApplyRepoContext(context.Background(), RepoContext{Repo: "acme/net", State: ContextPresent, SHA: "x", Claims: readFile(t, hardenedFile)})
		require.NoError(t, err)
		require.Zero(t, res.Retired)
		require.Len(t, repo.rows, 3)
		require.Equal(t, UseWithheld, useOfClaim(t, svc, mustSyncedBy(t, repo, RelationRunbook, SubjectRepo)))
	})
	t.Run("the same repo read again keeps its rows", func(t *testing.T) {
		res := applyAs(t, svc, "node-new", "blob10", hardenedFile)
		require.Equal(t, SyncResult{Kept: 3}, res)
	})
}

func mustSyncedBy(t *testing.T, repo *fakeRepo, relation, kind string) Note {
	t.Helper()
	n, ok := syncedBy(repo, relation, kind)
	require.True(t, ok, relation)
	return n
}

func TestKnowledgeFor_OnlyTheStrongestCandidateSpeaksAsAnAnswer(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (*Service, *fakeRepo) {
		repo := newFakeRepo()
		svc, _ := clockedService(repo)
		applyAs(t, svc, "node-1", "blob1", "version: 1\nrunbook: https://wiki.example.com/net\nrules: [\"No console\"]\nreviewers: [t]\ntracker: {system: linear, key: NET}\nescalation: '#net'\n")
		return svc, repo
	}
	uses := func(k *Knowledge) []string {
		var out []string
		if k != nil {
			for _, c := range k.Claims {
				out = append(out, c.Relation+":"+c.Use)
			}
		}
		return out
	}

	t.Run("the strongest candidate", func(t *testing.T) {
		svc, _ := setup(t)
		k, err := svc.KnowledgeFor(ctx, "a-1", "111", []RepoCandidate{{Name: "acme/net", Strongest: true}})
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"runbook:answer", "ground_rule:answer", "reviewers:answer", "tracker:answer", "escalation:answer"}, uses(k))
	})
	t.Run("a weaker candidate only leads, whatever it says", func(t *testing.T) {
		svc, _ := setup(t)
		k, err := svc.KnowledgeFor(ctx, "a-1", "111", []RepoCandidate{{Name: "acme/other", Strongest: true}, {Name: "acme/net"}})
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"runbook:lead", "ground_rule:lead", "reviewers:lead", "tracker:lead", "escalation:lead"}, uses(k))
	})
	t.Run("a weaker candidate the account's accepted deploys_from names is an answer", func(t *testing.T) {
		repo := newFakeRepo()
		svc, _ := clockedService(repo)
		applyAs(t, svc, "node-1", "blob1", "version: 1\nrunbook: https://wiki.example.com/net\ndeploys:\n  - account: '111'\n")
		d := mustSyncedBy(t, repo, RelationDeploysFrom, SubjectAccount)
		_, err := svc.Confirm(personCtx("u1"), d.ID, "boss@example.com", d.ContentHash)
		require.NoError(t, err)
		repo.checks[d.ID] = AnchorCheck{NoteID: d.ID, State: CheckFresh, CheckedAt: testNow}
		k, err := svc.KnowledgeFor(ctx, "a-1", "111", []RepoCandidate{{Name: "acme/other", Strongest: true}, {Name: "acme/net"}})
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"runbook:answer", "deploys_from:answer"}, uses(k))
	})
	t.Run("an unaccepted deploys lead backs nothing", func(t *testing.T) {
		repo := newFakeRepo()
		svc, _ := clockedService(repo)
		applyAs(t, svc, "node-1", "blob1", "version: 1\nrunbook: https://wiki.example.com/net\ndeploys:\n  - account: '111'\n")
		k, err := svc.KnowledgeFor(ctx, "a-1", "111", []RepoCandidate{{Name: "acme/other", Strongest: true}, {Name: "acme/net"}})
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"runbook:lead", "deploys_from:lead"}, uses(k))
	})
}

// A person who deletes a claim a file declares is not argued with at the same blob.
func TestApplyRepoContext_ADeletedClaimStaysDeleted(t *testing.T) {
	ctx := personCtx("u1")
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	applyAs(t, svc, "node-1", "blob1", hardenedFile)
	runbook := mustSyncedBy(t, repo, RelationRunbook, SubjectRepo)
	deploys := mustSyncedBy(t, repo, RelationDeploysFrom, SubjectAccount)
	require.NoError(t, svc.Delete(ctx, runbook.ID, "u1@b.example"))
	require.NoError(t, svc.Delete(ctx, deploys.ID, "u1@b.example"))

	t.Run("the same blob does not bring it back", func(t *testing.T) {
		res := applyAs(t, svc, "node-1", "blob1", hardenedFile)
		require.Equal(t, 2, res.Suppressed)
		require.Equal(t, 0, res.Added)
		_, ok := syncedBy(repo, RelationRunbook, SubjectRepo)
		require.False(t, ok)
		_, ok = syncedBy(repo, RelationDeploysFrom, SubjectAccount)
		require.False(t, ok)
		require.Len(t, repo.rows, 1, "the reviewers claim, which nobody deleted, is still there")
	})
	t.Run("a new blob with the value brings it back as a lead, never an answer", func(t *testing.T) {
		res := applyAs(t, svc, "node-1", "blob2", hardenedFile)
		require.Equal(t, 2, res.Added)
		back := mustSyncedBy(t, repo, RelationRunbook, SubjectRepo)
		require.Equal(t, StatusProposed, back.Status)
		require.Equal(t, UseLead, useOfClaim(t, svc, back))
		require.Equal(t, UseAnswer, useOfClaim(t, svc, mustSyncedBy(t, repo, RelationReviewers, SubjectRepo)), "what nobody deleted stays an answer")
	})
	t.Run("a value that leaves the file is forgotten, and is new if it returns", func(t *testing.T) {
		applyAs(t, svc, "node-1", "blob3", "version: 1\nreviewers: [team-a]\n")
		require.Empty(t, repo.tombstones)
		applyAs(t, svc, "node-1", "blob4", hardenedFile)
		require.Equal(t, UseAnswer, useOfClaim(t, svc, mustSyncedBy(t, repo, RelationRunbook, SubjectRepo)))
	})
	t.Run("a deleted note that no file wrote leaves no tombstone", func(t *testing.T) {
		before := len(repo.tombstones)
		declare(t, svc, RelationRunbook, SubjectAsset, "a-1", `{"url":"https://x.example.com"}`)
		for id, n := range repo.rows {
			if n.Origin == "" {
				require.NoError(t, svc.Delete(ctx, id, "u1@b.example"))
			}
		}
		require.Len(t, repo.tombstones, before)
	})
}

func TestSetRepoIgnored_RetiresAndStopsReading(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	applyAs(t, svc, "node-1", "blob1", hardenedFile)
	require.NoError(t, svc.SetRepoIgnored(context.Background(), "Acme/Net", "boss@example.com", true))
	require.Empty(t, repo.rows)

	res := applyAs(t, svc, "node-1", "blob2", hardenedFile)
	require.Equal(t, SyncResult{}, res)
	require.Empty(t, repo.rows, "the file is still there, and is not read")

	repos, err := svc.ContextRepos(context.Background())
	require.NoError(t, err)
	require.Equal(t, []ContextRepo{{Repo: "acme/net", Ignored: true}}, repos)

	require.NoError(t, svc.SetRepoIgnored(context.Background(), "acme/net", "boss@example.com", false))
	applyAs(t, svc, "node-1", "blob2", hardenedFile)
	require.Len(t, repo.rows, 3)
	require.Error(t, svc.SetRepoIgnored(context.Background(), "not a repo", "x", true))
}

func TestContextRepoHandlers(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	applyAs(t, svc, "node-1", "blob1", hardenedFile)
	h := NewHandler(svc)
	admin := auth.ContextWithUser(context.Background(), auth.User{ID: "u1", Email: "u1@b.example", Role: auth.RoleAdmin})

	rec := httptest.NewRecorder()
	h.SetContextRepo(rec, exportRequest(admin, http.MethodPut, "/api/notes/context-repos", `{"repo":"Acme/Net","ignored":true}`))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.JSONEq(t, `{"repo":"acme/net","ignored":true}`, rec.Body.String())
	require.Empty(t, repo.rows)

	rec = httptest.NewRecorder()
	h.ContextRepos(rec, exportRequest(admin, http.MethodGet, "/api/notes/context-repos", ""))
	require.JSONEq(t, `[{"repo":"acme/net","ignored":true}]`, rec.Body.String())

	for _, body := range []string{`{`, `{"repo":"x","ignored":true}`} {
		rec = httptest.NewRecorder()
		h.SetContextRepo(rec, exportRequest(admin, http.MethodPut, "/api/notes/context-repos", body))
		require.Equal(t, http.StatusBadRequest, rec.Code, body)
	}
	scoped := estatescope.With(admin, scopeOf(t, "111"))
	rec = httptest.NewRecorder()
	h.SetContextRepo(rec, exportRequest(scoped, http.MethodPut, "/api/notes/context-repos", `{"repo":"acme/net","ignored":false}`))
	require.Equal(t, http.StatusForbidden, rec.Code)
	rec = httptest.NewRecorder()
	h.ContextRepos(rec, exportRequest(scoped, http.MethodGet, "/api/notes/context-repos", ""))
	require.Equal(t, http.StatusForbidden, rec.Code)
}

// File leads have their own listing: a repo cannot push an agent's proposal out of the page.
func TestProposals_FileLeadsAreListedApartFromAgentsProposals(t *testing.T) {
	r := newProposalRig()
	_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "acme/infra"))
	require.NoError(t, err)
	_, err = r.svc.ApplyRepoContext(context.Background(), present("blob1", readFile(t, hardenedFile)))
	require.NoError(t, err)

	agents, err := r.svc.Proposals(personCtx("u2"), false)
	require.NoError(t, err)
	require.Len(t, agents, 1)
	require.Equal(t, AuthorAgent, agents[0].AuthorKind)
	files, err := r.svc.Proposals(personCtx("u2"), true)
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, RelationDeploysFrom, files[0].Relation)
	require.Equal(t, AuthorSync, files[0].AuthorKind)

	h := NewHandler(r.svc)
	list := func(query string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.List(rec, asUser("u2", auth.RoleAdmin)(httptest.NewRequest(http.MethodGet, "/api/notes?claims=proposed"+query, nil)))
		return rec
	}
	require.Contains(t, list("&origin=file").Body.String(), "sync:github")
	require.NotContains(t, list("").Body.String(), "sync:github")
	require.Equal(t, http.StatusBadRequest, list("&origin=other").Code)
}
