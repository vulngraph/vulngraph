package note

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

func seededExportService(t *testing.T) (*Service, *fakeRepo) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	declare(t, svc, RelationDeploysFrom, SubjectAccount, "111", `{"repo":"acme/infra","path":"envs/prod"}`, "111", "222")
	declare(t, svc, RelationAccountableTeam, SubjectAccount, "111", `{"team":"payments"}`)
	declare(t, svc, RelationRunbook, SubjectAsset, "a-1", `{"url":"https://wiki.example.com/db"}`, "*")
	declare(t, svc, RelationGroundRule, SubjectEstate, EstateSubjectID, `{"text":"two reviewers\nfor prod"}`, "*")
	declare(t, svc, RelationReviewers, SubjectRepo, "acme/infra", `{"teams":["team-a","team-b"]}`)
	return svc, repo
}

func TestExportYAML(t *testing.T) {
	svc, repo := seededExportService(t)
	// What is not a person's confirmed claim stays out.
	_, err := svc.Add(context.Background(), newReq("a plain note", 5*day))
	require.NoError(t, err)
	seedClaim(t, repo, "proposal", RelationRunbook, SubjectAsset, "a-9", `{"url":"https://x.example.com/p"}`)
	p := repo.rows["proposal"]
	p.Status = StatusProposed
	repo.rows["proposal"] = p
	_, err = svc.ApplyRepoContext(context.Background(), present("blob1", readFile(t, goodContext)))
	require.NoError(t, err)

	out, err := svc.ExportYAML(context.Background())
	require.NoError(t, err)
	text := string(out)
	require.Contains(t, text, "version: 1")
	for _, want := range []string{"kind: account", "id: \"111\"", "relation: deploys_from", "path: envs/prod", "kind: asset", "kind: estate", "kind: repo", "id: acme/infra", "two reviewers"} {
		require.Contains(t, text, want)
	}
	require.Equal(t, 1, strings.Count(text, "id: \"111\""), "claims are grouped by subject")
	for _, out := range []string{"a plain note", "a-9", "context", "wiki.example.com/net", "sync"} {
		require.NotContains(t, text, out)
	}

	t.Run("an API key may not export", func(t *testing.T) {
		_, err := svc.ExportYAML(keyCtx())
		require.ErrorIs(t, err, ErrNeedsPerson)
	})
	t.Run("an empty estate exports an empty list", func(t *testing.T) {
		empty, _ := clockedService(newFakeRepo())
		out, err := empty.ExportYAML(context.Background())
		require.NoError(t, err)
		require.Equal(t, "version: 1\nsubjects: []\n", string(out))
	})
}

func importerCtx(id string) context.Context { return personCtx(id) }

func TestImportYAML_RoundTripsAsProposalsThatAnotherPersonAccepts(t *testing.T) {
	src, _ := seededExportService(t)
	exported, err := src.ExportYAML(context.Background())
	require.NoError(t, err)

	repo := newFakeRepo()
	dst, audit := clockedService(repo)
	res, err := dst.ImportYAML(importerCtx("u1"), exported, "u1@b.example")
	require.NoError(t, err)
	require.Equal(t, 5, res.Created)
	require.Empty(t, res.Skipped)

	require.Len(t, repo.rows, 5)
	for _, n := range repo.rows {
		require.Equal(t, StatusProposed, n.Status, "nothing is declared by an import")
		require.Equal(t, AuthorPerson, n.AuthorKind)
		require.Equal(t, "u1@b.example", n.Author)
		require.Equal(t, "u1", n.Proposer.UserID)
		require.NotEmpty(t, n.ContentHash)
		require.Equal(t, UseLead, useOfClaim(t, dst, n))
	}
	var imports int
	for _, e := range audit.events {
		if e.Action == AuditActionPropose && strings.Contains(e.Details, `"import":true`) {
			imports++
		}
	}
	require.Equal(t, 5, imports)

	t.Run("an import's claims are not served before review", func(t *testing.T) {
		k, err := dst.KnowledgeFor(context.Background(), "a-1", "111", []string{"acme/infra"})
		require.NoError(t, err)
		require.Nil(t, k)
		k, err = dst.KnowledgeFor(credCtx(t, "k1", "u1"), "a-1", "111", []string{"acme/infra"})
		require.NoError(t, err)
		require.Nil(t, k, "not even to a key of the importer")
	})
	t.Run("the importer cannot accept their own import", func(t *testing.T) {
		for _, n := range repo.rows {
			_, err := dst.Confirm(personCtx("u1"), n.ID, "u1@b.example", n.ContentHash)
			require.ErrorIs(t, err, ErrOwnProposal)
		}
	})
	t.Run("the importer's own email cannot accept it under another user id, or without an id", func(t *testing.T) {
		for _, n := range repo.rows {
			other := auth.ContextWithUser(context.Background(), auth.User{ID: "u9", Email: "U1@b.example", Role: auth.RoleAdmin})
			_, err := dst.Confirm(other, n.ID, "u1@b.example", n.ContentHash)
			require.ErrorIs(t, err, ErrOwnProposal)
			anon := auth.ContextWithUser(context.Background(), auth.User{Email: "u2@b.example", Role: auth.RoleAdmin})
			_, err = dst.Confirm(anon, n.ID, "u2@b.example", n.ContentHash)
			require.ErrorIs(t, err, ErrReviewerUnidentified)
		}
	})
	t.Run("nothing accepts a claim in bulk: each needs the hash that was reviewed", func(t *testing.T) {
		for _, n := range repo.rows {
			_, err := dst.Confirm(personCtx("u2"), n.ID, "u2@b.example", "")
			require.ErrorIs(t, err, ErrIfHashRequired)
		}
	})
	t.Run("another person accepts claim by claim, and the export matches what was imported", func(t *testing.T) {
		for _, n := range repo.rows {
			_, err := dst.Confirm(personCtx("u2"), n.ID, "u2@b.example", n.ContentHash)
			require.NoError(t, err)
		}
		again, err := dst.ExportYAML(context.Background())
		require.NoError(t, err)
		require.Equal(t, string(exported), string(again))
	})
}

func TestImportYAML_SkipsWhatItCannotQueue(t *testing.T) {
	svc, repo := seededExportService(t)
	doc := `
version: 1
subjects:
  - kind: asset
    id: a-1
    claims:
      - relation: runbook
        value: {url: "https://wiki.example.com/db"}
      - relation: runbook
        value: {url: "http://insecure.example.com"}
      - relation: reviewers
        value: {teams: []}
      - relation: nonsense
        value: {x: 1}
      - relation: note
        value: {text: hi}
      - relation: tracker
        value: {system: linear, key: NET}
        audience: ["bad id"]
      - relation: tracker
        value: {system: linear, key: OPS}
        audience: ["111"]
  - kind: finding
    id: f-1
    claims:
      - relation: runbook
        value: {url: "https://wiki.example.com/f"}
  - kind: repo
    id: not-a-repo
    claims:
      - relation: runbook
        value: {url: "https://wiki.example.com/r"}
  - kind: estate
    id: estate
    claims:
      - relation: ground_rule
        value: {text: "a rule", extra: 1}
`
	res, err := svc.ImportYAML(importerCtx("u1"), []byte(doc), "u1@b.example")
	require.NoError(t, err)
	require.Equal(t, 1, res.Created)
	require.Len(t, res.Skipped, 9)
	require.Equal(t, "already declared", res.Skipped[0].Reason)
	require.Contains(t, res.Skipped[1].Reason, "https URL")
	require.Contains(t, res.Skipped[2].Reason, "1 to 10 teams")
	require.Equal(t, "nonsense", res.Skipped[3].Relation)
	require.Contains(t, res.Skipped[4].Reason, "not a claim")
	require.Contains(t, res.Skipped[5].Reason, "account ids")
	require.Contains(t, res.Skipped[6].Reason, "finding")
	require.Contains(t, res.Skipped[7].Reason, "valid repo")
	require.Contains(t, res.Skipped[8].Reason, "value does not match")
	for _, n := range repo.rows {
		if n.Status == StatusProposed {
			require.Equal(t, RelationTracker, n.Relation)
			require.Equal(t, []string{"111"}, n.Audience)
		}
	}

	t.Run("importing it again finds it waiting", func(t *testing.T) {
		res, err := svc.ImportYAML(importerCtx("u1"), []byte(doc), "u1@b.example")
		require.NoError(t, err)
		require.Zero(t, res.Created)
		require.Equal(t, "already waiting for review", res.Skipped[6].Reason)
	})
}

func TestImportYAML_Refusals(t *testing.T) {
	svc, _ := clockedService(newFakeRepo())
	valid := "version: 1\nsubjects: []\n"
	t.Run("an API key", func(t *testing.T) {
		_, err := svc.ImportYAML(keyCtx(), []byte(valid), "k")
		require.ErrorIs(t, err, ErrNeedsPerson)
	})
	t.Run("no signed-in person", func(t *testing.T) {
		_, err := svc.ImportYAML(context.Background(), []byte(valid), "")
		require.ErrorIs(t, err, ErrNeedsPerson)
	})
	for name, doc := range map[string]string{
		"not yaml":          "version: [1",
		"another version":   "version: 2\nsubjects: []\n",
		"no version":        "subjects: []\n",
		"two documents":     valid + "---\n" + valid,
		"an alias":          "version: 1\nsubjects:\n  - kind: asset\n    id: &a x\n    claims: []\n  - kind: asset\n    id: *a\n    claims: []\n",
		"a list":            "- a\n",
		"subjects as text":  "version: 1\nsubjects: x\n",
		"too large":         "version: 1\n#" + strings.Repeat("x", MaxImportBytes),
		"too deeply nested": "version: 1\nsubjects: " + strings.Repeat("[", 30) + strings.Repeat("]", 30) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := svc.ImportYAML(importerCtx("u1"), []byte(doc), "u1@b.example")
			var invalid InvalidImportError
			require.ErrorAs(t, err, &invalid)
		})
	}
	t.Run("only MaxImportClaims entries are read", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("version: 1\nsubjects:\n")
		for i := range MaxImportClaims + 3 {
			fmt.Fprintf(&b, "  - kind: estate\n    id: estate\n    claims:\n      - relation: ground_rule\n        value: {text: \"rule %d\"}\n", i)
		}
		repo := newFakeRepo()
		s, _ := clockedService(repo)
		res, err := s.ImportYAML(importerCtx("u1"), []byte(b.String()), "u1@b.example")
		require.NoError(t, err)
		require.LessOrEqual(t, res.Created, MaxImportClaims)
		require.Len(t, res.Skipped, MaxImportClaims+3-res.Created)
		require.Contains(t, res.Skipped[len(res.Skipped)-1].Reason, "at most")
	})
	t.Run("a full review queue skips the entry and goes on", func(t *testing.T) {
		repo := newFakeRepo()
		s, _ := clockedService(repo)
		var b strings.Builder
		b.WriteString("version: 1\nsubjects:\n  - kind: account\n    id: '111'\n    claims:\n")
		for i := range MaxActiveProposalsPerSubject + 2 {
			fmt.Fprintf(&b, "      - relation: ground_rule\n        value: {text: \"rule %d\"}\n", i)
		}
		res, err := s.ImportYAML(importerCtx("u1"), []byte(b.String()), "u1@b.example")
		require.NoError(t, err)
		require.Equal(t, MaxActiveProposalsPerSubject, res.Created)
		require.Len(t, res.Skipped, 2)
		require.Contains(t, res.Skipped[0].Reason, "no room")
	})
}

func exportRequest(ctx context.Context, method, target, body string) *http.Request {
	return httptest.NewRequest(method, target, strings.NewReader(body)).WithContext(ctx)
}

func TestExportImportHandlers(t *testing.T) {
	svc, _ := seededExportService(t)
	h := NewHandler(svc)
	admin := auth.ContextWithUser(context.Background(), auth.User{ID: "u1", Email: "u1@b.example", Role: auth.RoleAdmin})

	rec := httptest.NewRecorder()
	h.Export(rec, exportRequest(admin, http.MethodGet, "/api/notes/export", ""))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "application/yaml", rec.Header().Get("Content-Type"))
	require.Contains(t, rec.Header().Get("Content-Disposition"), "attachment")
	exported := rec.Body.String()
	require.Contains(t, exported, "relation: runbook")

	t.Run("a credential limited to some accounts is refused both", func(t *testing.T) {
		scoped := estatescope.With(admin, scopeOf(t, "111"))
		rec := httptest.NewRecorder()
		h.Export(rec, exportRequest(scoped, http.MethodGet, "/api/notes/export", ""))
		require.Equal(t, http.StatusForbidden, rec.Code)
		rec = httptest.NewRecorder()
		h.Import(rec, exportRequest(scoped, http.MethodPost, "/api/notes/import", exported))
		require.Equal(t, http.StatusForbidden, rec.Code)
	})
	t.Run("an import queues proposals and reports what it skipped", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.Import(rec, exportRequest(admin, http.MethodPost, "/api/notes/import", exported))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got importResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.Zero(t, got.Created, "everything exported is already declared")
		require.Len(t, got.Skipped, 5)
		require.Equal(t, "already declared", got.Skipped[0].Reason)
	})
	t.Run("a document that is not an export is a 400", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.Import(rec, exportRequest(admin, http.MethodPost, "/api/notes/import", "version: 9\n"))
		require.Equal(t, http.StatusBadRequest, rec.Code)
		require.Contains(t, rec.Body.String(), "not a valid claims export")
	})
	t.Run("an oversized body is a 400", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.Import(rec, exportRequest(admin, http.MethodPost, "/api/notes/import", strings.Repeat("x", MaxImportBytes+10)))
		require.Equal(t, http.StatusBadRequest, rec.Code)
	})
	t.Run("an API key is refused", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.Import(rec, exportRequest(auth.ContextWithAPIKey(admin, auth.APIKeyRecord{ID: "k", UserID: "u1"}), http.MethodPost, "/api/notes/import", exported))
		require.Equal(t, http.StatusForbidden, rec.Code)
	})
}
