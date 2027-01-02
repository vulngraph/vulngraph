package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/alertctx"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/assetctx"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/internal/jobs"
)

// claimRepo is an in-memory note.Repo for the scenarios. Like the note package's
// fake it returns every proposal whoever asks, so the service's own filter is what the scenarios test.
type claimRepo struct {
	rows      map[string]note.Note
	checks    map[string]note.AnchorCheck
	searchErr error
}

func (r *claimRepo) InsertIfRoom(_ context.Context, n note.Note, now time.Time, _ note.Caps) (note.Note, error) {
	n.ID = fmt.Sprintf("00000000-0000-0000-0000-%012d", len(r.rows)+1)
	n.CreatedAt = now
	r.rows[n.ID] = n
	return n, nil
}
func (r *claimRepo) DeleteExpired(context.Context, time.Time) (int64, error) { return 0, nil }
func (r *claimRepo) ListActive(context.Context, string, string, time.Time) ([]note.Note, error) {
	return nil, nil
}
func (r *claimRepo) Get(_ context.Context, id string) (note.Note, error) {
	n, ok := r.rows[id]
	if !ok {
		return note.Note{}, note.ErrNotFound
	}
	return n, nil
}

func (r *claimRepo) Confirm(_ context.Context, cur note.Note, by, ifHash string, now time.Time, _ note.Caps, _ []string, _ string) (note.Note, error) {
	n, ok := r.rows[cur.ID]
	if !ok || n.Status != note.StatusProposed || n.Expired(now) || n.ContentHash != ifHash {
		return note.Note{}, note.ErrNotFound
	}
	n.Status, n.ConfirmedBy, n.ConfirmedAt = note.StatusConfirmed, by, now
	r.rows[cur.ID] = n
	return n, nil
}

func (r *claimRepo) ListDeclared(context.Context, time.Time, int) ([]note.Note, error) {
	return nil, nil
}

func (r *claimRepo) ListSynced(_ context.Context, repo string) ([]note.Note, error) {
	var out []note.Note
	for _, n := range r.rows {
		if n.Origin != "" && n.OriginRef == repo {
			out = append(out, n)
		}
	}
	return out, nil
}

func (r *claimRepo) ListSyncedRepos(context.Context) ([]note.SyncedRepo, error) {
	var out []note.SyncedRepo
	for _, n := range r.rows {
		if n.Origin != "" && !slices.ContainsFunc(out, func(s note.SyncedRepo) bool { return s.Ref == n.OriginRef }) {
			out = append(out, note.SyncedRepo{Ref: n.OriginRef, Name: n.OriginName, ID: n.OriginRefID})
		}
	}
	return out, nil
}

func (r *claimRepo) AddTombstone(context.Context, note.Tombstone) error { return nil }
func (r *claimRepo) ListTombstones(context.Context, string) ([]note.Tombstone, error) {
	return nil, nil
}
func (r *claimRepo) DeleteTombstones(context.Context, string, []string) error { return nil }
func (r *claimRepo) SetIgnored(context.Context, string, string, bool) error   { return nil }
func (r *claimRepo) ListIgnored(context.Context) ([]string, error)            { return nil, nil }

func (r *claimRepo) InsertSynced(_ context.Context, n note.Note) (note.Note, error) {
	n.ID = fmt.Sprintf("00000000-0000-0000-0000-%012d", len(r.rows)+1)
	n.CreatedAt = time.Now()
	r.rows[n.ID] = n
	return n, nil
}

func (r *claimRepo) RenewSynced(_ context.Context, id, anchor string, expiresAt time.Time, follow bool, audience []string, hash string) error {
	n := r.rows[id]
	n.Anchor, n.ExpiresAt, n.VerifyBy, n.SourceUnreadAt = anchor, expiresAt, expiresAt, time.Time{}
	if follow {
		n.Audience, n.ContentHash = audience, hash
	}
	r.rows[id] = n
	return nil
}

func (r *claimRepo) DeleteSynced(_ context.Context, ids []string) (int64, error) {
	for _, id := range ids {
		delete(r.rows, id)
	}
	return int64(len(ids)), nil
}

func (r *claimRepo) MarkSyncedUnread(_ context.Context, repo string, now time.Time) (int64, error) {
	var count int64
	for id, n := range r.rows {
		if n.Origin != "" && n.OriginRef == repo {
			n.SourceUnreadAt = now
			r.rows[id] = n
			count++
		}
	}
	return count, nil
}

func (r *claimRepo) Delete(_ context.Context, id string) error {
	delete(r.rows, id)
	return nil
}

func (r *claimRepo) ListProposed(_ context.Context, now time.Time, _ int, fromFile bool) ([]note.Note, error) {
	var out []note.Note
	for _, n := range r.rows {
		if n.IsClaim() && n.Status == note.StatusProposed && !n.Expired(now) && (n.Origin != "") == fromFile {
			out = append(out, n)
		}
	}
	return out, nil
}

func (r *claimRepo) AddCitation(_ context.Context, id, credential string) error {
	n := r.rows[id]
	if n.Proposer.CredentialID != credential && !slices.Contains(n.Citations, credential) {
		n.Citations = append(n.Citations, credential)
		r.rows[id] = n
	}
	return nil
}

func (r *claimRepo) SetOutcomeVerified(_ context.Context, id string, fixedAt, verifyBy, _ time.Time) error {
	n := r.rows[id]
	n.VerifiedByOutcomeAt, n.VerifyBy = fixedAt, verifyBy
	r.rows[id] = n
	return nil
}
func (r *claimRepo) ListByRelation(context.Context, string, string, string, time.Time, int) ([]note.Note, error) {
	return nil, nil
}

func (r *claimRepo) ListRelationPage(context.Context, string, string, string, time.Time, *note.PageCursor, int) ([]note.Note, error) {
	return nil, nil
}

func (r *claimRepo) ListClaims(_ context.Context, subjects []note.Subject, now time.Time, _ string) ([]note.Note, error) {
	var out []note.Note
	for _, n := range r.rows {
		for _, s := range subjects {
			if n.IsClaim() && !n.Expired(now) && n.SubjectKind == s.Kind && n.SubjectID == s.ID {
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// SearchClaims filters like the Postgres query, with every word of the text
// contained in the value standing in for full text search; newest first.
func (r *claimRepo) SearchClaims(_ context.Context, f note.ClaimFilter, now time.Time, limit int) ([]note.Note, error) {
	if r.searchErr != nil {
		return nil, r.searchErr
	}
	var out []note.Note
	for _, n := range r.rows {
		switch {
		case !n.IsClaim() || n.Expired(now):
		case len(f.Relations) > 0 && !slices.Contains(f.Relations, n.Relation):
		case len(f.SubjectKinds) > 0 && !slices.Contains(f.SubjectKinds, n.SubjectKind):
		case f.SubjectID != "" && n.SubjectID != f.SubjectID:
		case f.Scoped && !scopedAdmits(f, n):
		case !containsWords(string(n.Value), f.Text):
		default:
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// scopedAdmits is the Postgres predicate for a caller limited to some accounts.
func scopedAdmits(f note.ClaimFilter, n note.Note) bool {
	if (n.Status != note.StatusProposed || n.Origin != "") && !slices.ContainsFunc(n.Audience, func(a string) bool { return slices.Contains(f.AudienceAny, a) }) {
		return false
	}
	return n.SubjectKind != note.SubjectAccount || slices.Contains(f.ScopeAccounts, n.SubjectID)
}

func containsWords(value, text string) bool {
	for _, w := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if !strings.Contains(strings.ToLower(value), w) {
			return false
		}
	}
	return true
}

func (r *claimRepo) ListClaimsPage(context.Context, string, string, time.Time, *note.PageCursor, int) ([]note.Note, error) {
	return nil, nil
}

func (r *claimRepo) ListRecheckClaims(_ context.Context, runStarted, now time.Time, _ int) ([]note.Note, error) {
	var out []note.Note
	for _, n := range r.rows {
		if c, ok := r.checks[n.ID]; note.NeedsCheck(n) && (n.SubjectKind == note.SubjectAsset || n.SubjectKind == note.SubjectAccount) && !n.Expired(now) && (!ok || c.CheckedAt.Before(runStarted)) {
			out = append(out, n)
		}
	}
	return out, nil
}

func (r *claimRepo) Checks(_ context.Context, ids []string) (map[string]note.AnchorCheck, error) {
	out := map[string]note.AnchorCheck{}
	for _, id := range ids {
		if c, ok := r.checks[id]; ok {
			out[id] = c
		}
	}
	return out, nil
}

func (r *claimRepo) SaveCheck(_ context.Context, c note.AnchorCheck) error {
	r.checks[c.NoteID] = c
	return nil
}

// graphFake is the asset side the handler and the recheck job both read. It
// is mutable so a scenario can move the repo, delete the asset or break the read.
type graphFake struct {
	fakeAssets
	a        asset.Asset
	gone     bool
	repo     string
	fixError error
	// noRepos: the fix location is known and no repo declares the asset.
	noRepos bool
	// accountTeams is how the account's IaC-attributed resources split by CODEOWNERS team.
	accountTeams map[string]int
	accountErr   error
}

func (g *graphFake) AccountsByIDs(_ context.Context, ids []string) (map[string]string, error) {
	out := map[string]string{}
	for _, id := range ids {
		if id == g.a.ID && !g.gone {
			out[id] = g.a.AccountID
		}
	}
	return out, nil
}

// AssetAccount and FindingResource are what a proposal's evidence resolves
// against: the one asset, and one finding on it.
func (g *graphFake) AssetAccount(_ context.Context, id string) (string, bool, error) {
	return g.a.AccountID, id == g.a.ID && !g.gone, nil
}

func (g *graphFake) FindingResource(_ context.Context, id string) (string, bool, error) {
	return g.a.ID, id == "f-1", nil
}

func (g *graphFake) AccountAttribution(_ context.Context, account string) (asset.AccountAttribution, error) {
	if g.accountErr != nil {
		return asset.AccountAttribution{}, g.accountErr
	}
	att := asset.AccountAttribution{Account: account, NewestSeen: time.Now()}
	for team, n := range g.accountTeams {
		att.Groups = append(att.Groups, asset.AttributionGroup{Repo: g.repo, Team: team, Resources: n})
	}
	return att, nil
}

func (g *graphFake) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	if g.gone {
		return asset.Asset{}, fmt.Errorf("GetInventory: %w", asset.ErrNotFound)
	}
	return g.a, nil
}

func (g *graphFake) BlastCorrelated(context.Context, string) error { return nil }

func (g *graphFake) FixLocation(context.Context, asset.Asset, []string) (asset.FixLocation, error) {
	if g.fixError != nil {
		return asset.FixLocation{Reason: "unreadable"}, g.fixError
	}
	if g.noRepos {
		return asset.FixLocation{Known: true}, nil
	}
	return asset.FixLocation{
		Known:  true,
		Repos:  []asset.FixRepo{{Repo: g.repo, Path: "stacks/db/main.tf", Confidence: "high", Codeowners: asset.CodeownersMatched, Team: "payments"}},
		Winner: &asset.FixWinner{Team: "payments"},
	}, nil
}

type scenario struct {
	t      *testing.T
	repo   *claimRepo
	svc    *note.Service
	graph  *graphFake
	worker *jobsWorker
}

type jobsWorker struct{ run func() }

func newScenario(t *testing.T) *scenario {
	repo := &claimRepo{rows: map[string]note.Note{}, checks: map[string]note.AnchorCheck{}}
	graph := &graphFake{a: asset.Asset{ID: "a-1", Name: "db", Type: "rds_instance", AccountID: "111", LastSeen: time.Now().Truncate(time.Hour)}, repo: "acme/infra", accountTeams: map[string]int{"payments": 90, "data": 10}}
	svc := note.NewService(repo).WithAssetAccounts(graph).WithEvidence(graph)
	w := jobs.NewNoteClaimRecheckWorker(svc, graph, graph, nil, nil, 0)
	return &scenario{t: t, repo: repo, svc: svc, graph: graph, worker: &jobsWorker{run: func() {
		require.NoError(t, w.Work(context.Background(), &river.Job[jobs.NoteClaimRecheckArgs]{}))
	}}}
}

func (s *scenario) declare(relation, kind, id, value string, audience ...string) note.Note {
	s.t.Helper()
	ctx := auth.ContextWithUser(context.Background(), auth.User{ID: "u1", Email: "admin@b.example", Role: auth.RoleAdmin})
	n, err := s.svc.Add(ctx, note.NewNote{
		SubjectKind: kind, SubjectID: id, Author: "admin@b.example", Relation: relation, Value: json.RawMessage(value),
		Audience: audience, ExpiresAt: time.Now().Add(100 * 24 * time.Hour),
	})
	require.NoError(s.t, err)
	return n
}

func (s *scenario) recheck() { s.worker.run() }

// context calls get_asset_context for the asset and returns the raw response
// text and the decoded knowledge block (nil when the key is absent).
func (s *scenario) context(ctx context.Context) (string, map[string]any) {
	s.t.Helper()
	resp := rpcCtx(s.t, ctx, s.handler(), `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"a-1"}}}`)
	require.Nil(s.t, resp.Error)
	text := resultText(s.t, resp)
	var out map[string]any
	require.NoError(s.t, json.Unmarshal([]byte(text[strings.Index(text, "{"):strings.LastIndex(text, "}")+1]), &out))
	k, _ := out["knowledge"].(map[string]any)
	return text, k
}

func (k knowledgeView) uses() []string {
	var out []string
	for _, c := range k.claims {
		out = append(out, c["relation"].(string)+":"+c["use"].(string))
	}
	return out
}

type knowledgeView struct {
	claims   []map[string]any
	withheld bool
}

func view(k map[string]any) knowledgeView {
	var v knowledgeView
	for _, c := range k["claims"].([]any) {
		v.claims = append(v.claims, c.(map[string]any))
	}
	v.withheld, _ = k["withheld_known"].(bool)
	return v
}

func scopedTo(accounts ...string) context.Context {
	ctx := auth.ContextWithAPIKey(viewerCtx(), auth.APIKeyRecord{ID: "k1", UserID: "u2", Scope: "read", Limits: auth.CredentialLimits{Accounts: accounts}})
	sc, _ := estatescope.New(accounts)
	return estatescope.With(ctx, sc)
}

const deploysFrom = `{"repo":"acme/infra","path":"stacks/db"}`

func TestKnowledgeScenarios(t *testing.T) {
	cases := []struct {
		name string
		run  func(t *testing.T, s *scenario)
	}{
		{"a: a declared deploys_from that is checked fresh is an answer", func(t *testing.T, s *scenario) {
			s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", deploysFrom)
			s.recheck()
			_, k := s.context(viewerCtx())
			v := view(k)
			require.Equal(t, []string{"deploys_from:answer"}, v.uses())
			require.Equal(t, "fresh", v.claims[0]["check"].(map[string]any)["state"])
			require.Equal(t, map[string]any{"kind": "asset", "id": "a-1"}, v.claims[0]["subject"])
			require.Equal(t, "acme/infra", v.claims[0]["value"].(map[string]any)["repo"])
		}},
		{"b: after the repo moves the claim is verify_first", func(t *testing.T, s *scenario) {
			s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", deploysFrom)
			s.recheck()
			s.graph.repo = "acme/new-home"
			s.recheck()
			_, k := s.context(viewerCtx())
			v := view(k)
			require.Equal(t, []string{"deploys_from:verify_first"}, v.uses())
			require.Equal(t, "contradicted", v.claims[0]["check"].(map[string]any)["state"])
		}},
		{"b2: a claim the evidence disputes from the start is never an answer", func(t *testing.T, s *scenario) {
			s.graph.repo = "acme/legacy"
			s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", deploysFrom)
			s.recheck()
			_, k := s.context(viewerCtx())
			require.Equal(t, []string{"deploys_from:verify_first"}, view(k).uses())
		}},
		{"c1: a deleted asset withholds the claim and says one exists", func(t *testing.T, s *scenario) {
			s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", deploysFrom)
			s.recheck()
			s.graph.gone = true
			s.recheck()
			// The handler itself fails on a missing asset; the knowledge reader is what is asserted.
			k, err := s.svc.KnowledgeFor(context.Background(), "a-1", "111", nil)
			require.NoError(t, err)
			require.Empty(t, k.Claims)
			require.True(t, k.WithheldKnown)
			require.Equal(t, note.WithheldReason, k.WithheldReason)
		}},
		{"c2: an asset not seen in 48h withholds the claim", func(t *testing.T, s *scenario) {
			s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", deploysFrom)
			s.recheck()
			s.graph.a.LastSeen = time.Now().Add(-49 * time.Hour)
			s.recheck()
			_, k := s.context(viewerCtx())
			require.Equal(t, true, k["withheld_known"])
			require.NotContains(t, k, "claims")
			for _, c := range s.repo.checks {
				require.Equal(t, "unknown", c.State)
				require.Equal(t, "not seen in recent syncs", c.Reason, "stale is unknown, never deleted")
			}
		}},
		{"d: a failed fix_location read is unknown and withheld, never an answer", func(t *testing.T, s *scenario) {
			s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", deploysFrom)
			s.graph.fixError = fmt.Errorf("ch down")
			s.recheck()
			text, k := s.context(viewerCtx())
			require.Equal(t, true, k["withheld_known"])
			require.NotContains(t, k, "claims")
			require.NotContains(t, text, `"use":"answer"`)
		}},
		{"e: a claim past verify_by is verify_first", func(t *testing.T, s *scenario) {
			n := s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", deploysFrom)
			s.recheck()
			n.VerifyBy = time.Now().Add(-time.Hour)
			s.repo.rows[n.ID] = n
			_, k := s.context(viewerCtx())
			require.Equal(t, []string{"deploys_from:verify_first"}, view(k).uses())
		}},
		{"f: a scoped caller outside the audience gets the response of an asset with no claims", func(t *testing.T, s *scenario) {
			empty := newScenario(t)
			want, _ := empty.context(scopedTo("111"))

			s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", deploysFrom, "222")
			s.declare(note.RelationAccountableTeam, note.SubjectAccount, "111", `{"team":"payments"}`)
			s.declare(note.RelationGroundRule, note.SubjectEstate, "estate", `{"text":"secret rule"}`, "333")
			s.recheck()
			got, k := s.context(scopedTo("111"))
			require.Nil(t, k)
			require.Equal(t, want, got, "byte-identical: no key, no count, no withheld_known")
		}},
		{"g: a scoped caller inside the audience sees the claim", func(t *testing.T, s *scenario) {
			s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", deploysFrom, "111")
			s.recheck()
			_, k := s.context(scopedTo("111", "999"))
			require.Equal(t, []string{"deploys_from:answer"}, view(k).uses())
		}},
		{"h: when the credential's scope loses the audience account the claim is hidden on the next call", func(t *testing.T, s *scenario) {
			s.graph.a.AccountID = "222"
			s.declare(note.RelationGroundRule, note.SubjectEstate, "estate", `{"text":"use change windows"}`, "111")
			_, k := s.context(scopedTo("111", "222"))
			require.Equal(t, []string{"ground_rule:answer"}, view(k).uses())

			_, k = s.context(scopedTo("222"))
			require.Nil(t, k, "scope shrank to an account outside the audience")
		}},
		{"i: a recheck that has not run recently is verify_first, not answer", func(t *testing.T, s *scenario) {
			n := s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", deploysFrom)
			s.repo.checks[n.ID] = note.AnchorCheck{NoteID: n.ID, State: note.CheckFresh, CheckedAt: time.Now().Add(-note.CheckFreshWithin - time.Minute)}
			_, k := s.context(viewerCtx())
			require.Equal(t, []string{"deploys_from:verify_first"}, view(k).uses())
		}},
		{"i2: a claim nobody has rechecked yet is verify_first", func(t *testing.T, s *scenario) {
			s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", deploysFrom)
			_, k := s.context(viewerCtx())
			v := view(k)
			require.Equal(t, []string{"deploys_from:verify_first"}, v.uses())
			require.NotContains(t, v.claims[0], "check")
		}},
		{"f2: an out-of-audience claim that is missing or unknown leaves no trace for a scoped caller", func(t *testing.T, s *scenario) {
			want, _ := newScenario(t).context(scopedTo("111"))
			n := s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", deploysFrom, "222")
			for _, state := range []string{note.CheckMissing, note.CheckUnknown} {
				s.repo.checks[n.ID] = note.AnchorCheck{NoteID: n.ID, State: state, CheckedAt: time.Now()}
				got, k := s.context(scopedTo("111"))
				require.Nil(t, k)
				require.Equal(t, want, got, "no withheld_known either: the caller may not know the claim exists")
			}
		}},
		{"f3: investigate_resource is byte-identical for a scoped caller with no visible claims", func(t *testing.T, s *scenario) {
			investigate := func(s *scenario, ctx context.Context) string {
				svc := assetctx.NewService(s.graph, fakeFindings{}).WithKnowledge(s.svc)
				out := svc.Investigate(ctx, s.graph.a, alertctx.Match{}, 10)
				b, err := json.Marshal(out)
				require.NoError(t, err)
				return string(b)
			}
			want := investigate(newScenario(t), scopedTo("111"))
			s.declare(note.RelationDeploysFrom, note.SubjectAsset, "a-1", deploysFrom, "222")
			s.declare(note.RelationGroundRule, note.SubjectEstate, "estate", `{"text":"secret"}`, "333")
			s.recheck()
			require.Equal(t, want, investigate(s, scopedTo("111")))
			require.NotContains(t, want, `"knowledge"`)

			s.declare(note.RelationGroundRule, note.SubjectEstate, "estate", `{"text":"visible"}`, "*")
			require.Contains(t, investigate(s, scopedTo("111")), `"visible"`)
		}},
		{"j: an estate ground rule for every credential is visible to a scoped caller", func(t *testing.T, s *scenario) {
			s.declare(note.RelationGroundRule, note.SubjectEstate, "estate", `{"text":"prod changes need two reviewers"}`, "*")
			_, k := s.context(scopedTo("111"))
			v := view(k)
			require.Equal(t, []string{"ground_rule:answer"}, v.uses())
			require.Equal(t, map[string]any{"text": "prod changes need two reviewers"}, v.claims[0]["value"])
		}},
		{"k: an account's declared team is an answer while the account's IaC agrees, and verify_first once it does not", func(t *testing.T, s *scenario) {
			s.declare(note.RelationAccountableTeam, note.SubjectAccount, "111", `{"team":"payments"}`)
			s.declare(note.RelationDeploysFrom, note.SubjectAccount, "111", `{"repo":"acme/other"}`)
			_, k := s.context(viewerCtx())
			require.ElementsMatch(t, []string{"accountable_team:verify_first", "deploys_from:verify_first"}, view(k).uses(), "not checked yet")

			s.recheck()
			_, k = s.context(viewerCtx())
			require.ElementsMatch(t, []string{"accountable_team:answer", "deploys_from:verify_first"}, view(k).uses())

			s.graph.accountTeams = map[string]int{"payments": 10, "data": 90}
			s.recheck()
			_, k = s.context(viewerCtx())
			require.ElementsMatch(t, []string{"accountable_team:verify_first", "deploys_from:verify_first"}, view(k).uses())
		}},
		{"k2: an account claim the graph cannot read is verify_first and still listed, never an answer", func(t *testing.T, s *scenario) {
			s.declare(note.RelationAccountableTeam, note.SubjectAccount, "111", `{"team":"payments"}`)
			s.graph.accountErr = fmt.Errorf("ch down")
			s.recheck()
			text, k := s.context(viewerCtx())
			require.Equal(t, []string{"accountable_team:verify_first"}, view(k).uses())
			require.NotContains(t, text, `"use":"answer"`)
			for _, c := range s.repo.checks {
				require.Equal(t, "unknown", c.State)
			}
		}},
		{"q: an agent proposes, a person accepts, the evidence moves, and nobody accepts their own credential's proposal", agentProposesAPersonAccepts},
		{"an unreadable claims store is known false, never an empty list", func(t *testing.T, s *scenario) {
			h := NewHandler(s.graph, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil).
				WithLimits(unlimited{}, unlimited{}).WithKnowledge(failingKnowledge{})
			resp := rpcCtx(t, viewerCtx(), h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_asset_context","arguments":{"asset_id":"a-1"}}}`)
			text := resultText(t, resp)
			var out map[string]any
			require.NoError(t, json.Unmarshal([]byte(text[strings.Index(text, "{"):strings.LastIndex(text, "}")+1]), &out))
			require.Equal(t, map[string]any{"known": false, "reason": "the declared knowledge could not be read"}, out["knowledge"])
			require.NotContains(t, text, "pg down", "the error text stays out of the response")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { tc.run(t, newScenario(t)) })
	}
}

type failingKnowledge struct{}

func (failingKnowledge) KnowledgeFor(context.Context, string, string, []note.RepoCandidate) (*note.Knowledge, error) {
	return nil, fmt.Errorf("pg down")
}

func (failingKnowledge) DeclaredFix(context.Context, string, string) (note.Declared, error) {
	return note.Declared{}, fmt.Errorf("pg down")
}

func (failingKnowledge) GroundRules(context.Context) (*note.Knowledge, error) {
	return nil, fmt.Errorf("pg down")
}

func (failingKnowledge) SearchKnowledge(context.Context, note.Search) (*note.Knowledge, error) {
	return nil, fmt.Errorf("pg down")
}
