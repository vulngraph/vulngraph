package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/note"
)

var recheckNow = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

type fakeClaimStore struct {
	claims     []note.Note
	checks     map[string]note.AnchorCheck
	saveErr    map[string]error
	listErr    error
	checksErr  error
	pages      int
	outcomes   map[string]time.Time
	outcomeErr error
}

func (f *fakeClaimStore) RecordOutcome(_ context.Context, n note.Note, fixedAt time.Time) error {
	if f.outcomeErr != nil {
		return f.outcomeErr
	}
	if f.outcomes == nil {
		f.outcomes = map[string]time.Time{}
	}
	f.outcomes[n.ID] = fixedAt
	return nil
}

// ClaimsToRecheck orders as the Postgres query does: never checked first, then
// least recently checked, leaving out anything checked since the run started.
func (f *fakeClaimStore) ClaimsToRecheck(_ context.Context, runStarted time.Time, limit int) ([]note.Note, error) {
	f.pages++
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []note.Note
	for _, c := range f.claims {
		if ch, ok := f.checks[c.ID]; !ok || ch.CheckedAt.Before(runStarted) {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ci, iok := f.checks[out[i].ID]
		cj, jok := f.checks[out[j].ID]
		switch {
		case iok != jok:
			return !iok
		case iok && !ci.CheckedAt.Equal(cj.CheckedAt):
			return ci.CheckedAt.Before(cj.CheckedAt)
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeClaimStore) Checks(_ context.Context, ids []string) (map[string]note.AnchorCheck, error) {
	if f.checksErr != nil {
		return nil, f.checksErr
	}
	out := map[string]note.AnchorCheck{}
	for _, id := range ids {
		if c, ok := f.checks[id]; ok {
			out[id] = c
		}
	}
	return out, nil
}

func (f *fakeClaimStore) SaveCheck(_ context.Context, c note.AnchorCheck) error {
	if err := f.saveErr[c.NoteID]; err != nil {
		return err
	}
	f.checks[c.NoteID] = c
	return nil
}

type fakeClaimAssets struct {
	assets         map[string]asset.Asset
	getErr         map[string]error
	fixes          map[string]asset.FixLocation
	fixErr         map[string]error
	getCalls       map[string]int
	correlationErr error
}

func (f *fakeClaimAssets) BlastCorrelated(context.Context, string) error { return f.correlationErr }

func (f *fakeClaimAssets) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	f.getCalls[id]++
	if err := f.getErr[id]; err != nil {
		return asset.Asset{}, err
	}
	a, ok := f.assets[id]
	if !ok {
		return asset.Asset{}, fmt.Errorf("GetInventory: %w", asset.ErrNotFound)
	}
	return a, nil
}

func (f *fakeClaimAssets) FixLocation(_ context.Context, a asset.Asset, _ []string) (asset.FixLocation, error) {
	if err := f.fixErr[a.ID]; err != nil {
		return asset.FixLocation{Known: false, Reason: "x"}, err
	}
	return f.fixes[a.ID], nil
}

var recheckClock = recheckNow

// newRecheckFixture's worker reads the package clock, which a test moves with advance.
func newRecheckFixture() (*NoteClaimRecheckWorker, *fakeClaimStore, *fakeClaimAssets) {
	recheckClock = recheckNow
	store := &fakeClaimStore{checks: map[string]note.AnchorCheck{}, saveErr: map[string]error{}}
	assets := &fakeClaimAssets{
		assets: map[string]asset.Asset{}, getErr: map[string]error{}, fixes: map[string]asset.FixLocation{},
		fixErr: map[string]error{}, getCalls: map[string]int{},
	}
	w := &NoteClaimRecheckWorker{claims: store, assets: assets, now: func() time.Time { return recheckClock }}
	return w, store, assets
}

func advance(d time.Duration) { recheckClock = recheckClock.Add(d) }

func claimOn(id, assetID string) note.Note {
	return deploysClaim(id, assetID, "acme/infra", "")
}

func deploysClaim(id, assetID, repo, path string) note.Note {
	v := fmt.Sprintf(`{"repo":%q}`, repo)
	if path != "" {
		v = fmt.Sprintf(`{"repo":%q,"path":%q}`, repo, path)
	}
	return note.Note{ID: id, SubjectKind: note.SubjectAsset, SubjectID: assetID, Relation: note.RelationDeploysFrom, Value: json.RawMessage(v)}
}

func teamClaim(id, relation, value string) note.Note {
	return note.Note{ID: id, SubjectKind: note.SubjectAsset, SubjectID: "a-1", Relation: relation, Value: json.RawMessage(value)}
}

func TestUnreadCodeownersIsUnknown(t *testing.T) {
	fl := asset.FixLocation{Known: true, Repos: []asset.FixRepo{{Confidence: "high", Codeowners: asset.CodeownersUnknown}}}
	for _, relation := range []string{note.RelationAccountableTeam, note.RelationReviewers} {
		obs := (claimEvidence{fix: fl}).judge(teamClaim("claim", relation, `["example/team"]`), recheckNow)
		require.Equal(t, note.CheckUnknown, obs.State)
	}
}

func TestContradictedClaimWithoutEdgesStaysUnknown(t *testing.T) {
	w, store, assets := newRecheckFixture()
	store.claims = []note.Note{claimOn("claim", "a-1")}
	store.checks["claim"] = note.AnchorCheck{NoteID: "claim", State: note.CheckContradicted, CheckedAt: recheckNow.Add(-time.Hour)}
	assets.assets["a-1"] = liveAsset("a-1")
	assets.fixes["a-1"] = asset.FixLocation{Known: true}
	for range 2 {
		require.NoError(t, w.Work(context.Background(), nil))
		require.Equal(t, note.CheckUnknown, store.checks["claim"].State)
		require.Equal(t, "no current defined_in edges to re-check a previously contradicted claim", store.checks["claim"].Reason)
		advance(time.Minute)
	}
}

func TestUnobservedClaimWithStaleCorrelationIsUnknown(t *testing.T) {
	w, store, assets := newRecheckFixture()
	store.claims = []note.Note{claimOn("claim", "a-1")}
	assets.assets["a-1"] = liveAsset("a-1")
	assets.fixes["a-1"] = asset.FixLocation{Known: true}
	assets.correlationErr = errors.New("stale sweep")
	require.NoError(t, w.Work(context.Background(), nil))
	require.Equal(t, note.CheckUnknown, store.checks["claim"].State)
}

func liveAsset(id string) asset.Asset {
	return asset.Asset{ID: id, LastSeen: recheckNow.Add(-time.Hour)}
}

func fixAt(repo string) asset.FixLocation {
	return asset.FixLocation{
		Known:  true,
		Repos:  []asset.FixRepo{{Repo: repo, Path: "main.tf", Confidence: "high", Codeowners: asset.CodeownersMatched, Team: "payments"}},
		Winner: &asset.FixWinner{Team: "payments"},
	}
}

func recheck(t *testing.T, w *NoteClaimRecheckWorker) error {
	t.Helper()
	return w.Work(context.Background(), &river.Job[NoteClaimRecheckArgs]{})
}

func TestNoteClaimRecheck_FreshOnlyWhenTheEvidenceAgrees(t *testing.T) {
	w, store, assets := newRecheckFixture()
	store.claims = []note.Note{claimOn("c1", "a-1")}
	assets.assets["a-1"] = liveAsset("a-1")

	t.Run("the first check already contradicts a claim the evidence disputes", func(t *testing.T) {
		assets.fixes["a-1"] = fixAt("acme/legacy")
		require.NoError(t, recheck(t, w))
		got := store.checks["c1"]
		require.Equal(t, note.CheckContradicted, got.State, "the first read is not a baseline to absorb")
		require.Contains(t, got.Reason, "acme/legacy")
	})
	t.Run("the evidence moving to the declared value is fresh", func(t *testing.T) {
		advance(time.Hour)
		assets.fixes["a-1"] = fixAt("acme/infra")
		require.NoError(t, recheck(t, w))
		require.Equal(t, note.CheckFresh, store.checks["c1"].State)
	})
	t.Run("the evidence moving away is contradicted", func(t *testing.T) {
		advance(time.Hour)
		assets.fixes["a-1"] = fixAt("acme/moved")
		require.NoError(t, recheck(t, w))
		require.Equal(t, note.CheckContradicted, store.checks["c1"].State)
	})
	t.Run("and coming back is fresh again", func(t *testing.T) {
		advance(time.Hour)
		assets.fixes["a-1"] = fixAt("acme/infra")
		require.NoError(t, recheck(t, w))
		require.Equal(t, note.CheckFresh, store.checks["c1"].State)
	})
	t.Run("unrelated churn changes nothing", func(t *testing.T) {
		before := store.checks["c1"]
		advance(time.Hour)
		fl := fixAt("acme/infra")
		fl.Repos[0].Team = "someone-else"
		fl.Winner = &asset.FixWinner{Team: "someone-else", Evidence: "new words"}
		assets.fixes["a-1"] = fl
		require.NoError(t, recheck(t, w))
		after := store.checks["c1"]
		require.Equal(t, note.CheckFresh, after.State, "a different owner does not contradict a repo claim")
		require.Equal(t, before.ChangedAt, after.ChangedAt)
	})
}

func TestCompareClaims(t *testing.T) {
	repo := func(r, p, conf, team string) asset.FixRepo {
		return asset.FixRepo{Repo: r, Path: p, Confidence: conf, Team: team}
	}
	cases := []struct {
		name  string
		claim note.Note
		fix   asset.FixLocation
		want  string
		why   string
	}{
		{"repo agrees", deploysClaim("c", "a", "acme/infra", ""), asset.FixLocation{Repos: []asset.FixRepo{repo("acme/infra", "x.tf", "high", "")}}, note.CheckFresh, ""},
		{"repo agrees case-insensitively", deploysClaim("c", "a", "Acme/Infra", ""), asset.FixLocation{Repos: []asset.FixRepo{repo("acme/infra", "", "high", "")}}, note.CheckFresh, ""},
		{"repo with a host prefix and .git", deploysClaim("c", "a", "acme/infra", ""), asset.FixLocation{Repos: []asset.FixRepo{repo("github.com/acme/infra.git", "", "high", "")}}, note.CheckFresh, ""},
		{"one of several candidates is the declared repo", deploysClaim("c", "a", "acme/infra", ""), asset.FixLocation{Repos: []asset.FixRepo{repo("acme/legacy", "", "high", ""), repo("acme/infra", "", "low", "")}}, note.CheckFresh, ""},
		{"repo differs", deploysClaim("c", "a", "acme/infra", ""), asset.FixLocation{Repos: []asset.FixRepo{repo("acme/legacy", "", "high", "")}}, note.CheckContradicted, "acme/legacy"},
		{"no candidates", deploysClaim("c", "a", "acme/infra", ""), asset.FixLocation{}, note.CheckUnobserved, noEvidence},
		{"declared repo at another path among truncated candidates", deploysClaim("c", "a", "acme/infra", "stacks/db"), asset.FixLocation{Truncated: true, Repos: []asset.FixRepo{repo("acme/infra", "other/x.tf", "high", "")}}, note.CheckUnknown, "more repos"},
		{"a match is still fresh when truncated", deploysClaim("c", "a", "acme/infra", ""), asset.FixLocation{Truncated: true, Repos: []asset.FixRepo{repo("acme/infra", "", "high", "")}}, note.CheckFresh, ""},
		{"team not among truncated candidates", teamClaim("c", note.RelationAccountableTeam, `{"team":"net"}`), asset.FixLocation{Truncated: true, Winner: &asset.FixWinner{Team: "payments"}}, note.CheckUnknown, "more repos"},
		{"reviewers not among truncated candidates", teamClaim("c", note.RelationReviewers, `{"teams":["a"]}`), asset.FixLocation{Truncated: true, Repos: []asset.FixRepo{repo("a/b", "", "high", "net")}}, note.CheckUnknown, "more repos"},
		{"team matched despite truncation", teamClaim("c", note.RelationAccountableTeam, `{"team":"payments"}`), asset.FixLocation{Truncated: true, Winner: &asset.FixWinner{Team: "payments"}}, note.CheckFresh, ""},
		{"declared repo not among truncated candidates", deploysClaim("c", "a", "acme/infra", ""), asset.FixLocation{Truncated: true, Repos: []asset.FixRepo{repo("acme/legacy", "", "high", "")}}, note.CheckUnknown, "more repos"},
		{"path agrees exactly", deploysClaim("c", "a", "acme/infra", "stacks/db/main.tf"), asset.FixLocation{Repos: []asset.FixRepo{repo("acme/infra", "stacks/db/main.tf", "high", "")}}, note.CheckFresh, ""},
		{"declared directory contains the file", deploysClaim("c", "a", "acme/infra", "stacks/db"), asset.FixLocation{Repos: []asset.FixRepo{repo("acme/infra", "stacks/db/main.tf", "high", "")}}, note.CheckFresh, ""},
		{"a sibling directory is not within", deploysClaim("c", "a", "acme/infra", "stacks/db"), asset.FixLocation{Repos: []asset.FixRepo{repo("acme/infra", "stacks/dbx/main.tf", "high", "")}}, note.CheckContradicted, "different path"},
		{"path unobserved", deploysClaim("c", "a", "acme/infra", "stacks/db"), asset.FixLocation{Repos: []asset.FixRepo{repo("acme/infra", "", "high", "")}}, note.CheckUnobserved, "not its path"},
		{"a second candidate at the declared path wins over a first at another", deploysClaim("c", "a", "acme/infra", "stacks/db"), asset.FixLocation{Repos: []asset.FixRepo{repo("acme/infra", "other/x.tf", "high", ""), repo("acme/infra", "stacks/db/x.tf", "low", "")}}, note.CheckFresh, ""},

		{"team is the routed owner", teamClaim("c", note.RelationAccountableTeam, `{"team":"Payments"}`), asset.FixLocation{Winner: &asset.FixWinner{Team: "payments"}}, note.CheckFresh, ""},
		{"team is a handle", teamClaim("c", note.RelationAccountableTeam, `{"team":"payments"}`), asset.FixLocation{Repos: []asset.FixRepo{repo("a/b", "", "high", "@acme/payments")}}, note.CheckFresh, ""},
		{"team is the CODEOWNERS team of a strongest candidate", teamClaim("c", note.RelationAccountableTeam, `{"team":"net"}`),
			asset.FixLocation{Winner: &asset.FixWinner{Team: "other"}, Repos: []asset.FixRepo{repo("a/b", "", "high", "other"), repo("c/d", "", "high", "net")}}, note.CheckFresh, ""},
		{"team is only on a weaker candidate", teamClaim("c", note.RelationAccountableTeam, `{"team":"net"}`),
			asset.FixLocation{Winner: &asset.FixWinner{Team: "other"}, Repos: []asset.FixRepo{repo("a/b", "", "high", "other"), repo("c/d", "", "low", "net")}}, note.CheckContradicted, "other"},
		{"team differs", teamClaim("c", note.RelationAccountableTeam, `{"team":"net"}`), asset.FixLocation{Winner: &asset.FixWinner{Team: "payments"}}, note.CheckContradicted, "payments"},
		{"no team observed", teamClaim("c", note.RelationAccountableTeam, `{"team":"net"}`), asset.FixLocation{Winner: &asset.FixWinner{}}, note.CheckUnobserved, noEvidence},
		{"no winner and no repos", teamClaim("c", note.RelationAccountableTeam, `{"team":"net"}`), asset.FixLocation{}, note.CheckUnobserved, noEvidence},

		{"reviewers overlap", teamClaim("c", note.RelationReviewers, `{"teams":["a","net"]}`), asset.FixLocation{Repos: []asset.FixRepo{repo("a/b", "", "high", "net")}}, note.CheckFresh, ""},
		{"reviewers do not overlap", teamClaim("c", note.RelationReviewers, `{"teams":["a","b"]}`), asset.FixLocation{Repos: []asset.FixRepo{repo("a/b", "", "high", "net")}}, note.CheckContradicted, "net"},
		{"reviewers with no CODEOWNERS team", teamClaim("c", note.RelationReviewers, `{"teams":["a"]}`), asset.FixLocation{Winner: &asset.FixWinner{Team: "tag-team"}, Repos: []asset.FixRepo{repo("a/b", "", "high", "")}}, note.CheckUnobserved, noEvidence},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.fix.Known = true
			got := claimEvidence{fix: tc.fix}.judge(tc.claim, recheckNow)
			require.Equal(t, tc.want, got.State, got.Reason)
			require.Contains(t, got.Reason, tc.why)
		})
	}
}

func TestNoteClaimRecheck_NeverFreshOnUnreadEvidence(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*fakeClaimAssets)
		state string
		why   string
	}{
		{"asset not found", func(a *fakeClaimAssets) { delete(a.assets, "a-1") }, note.CheckMissing, "not in inventory"},
		{"asset last seen 49h ago", func(a *fakeClaimAssets) {
			x := a.assets["a-1"]
			x.LastSeen = recheckNow.Add(-49 * time.Hour)
			a.assets["a-1"] = x
		}, note.CheckUnknown, "not seen in recent syncs"},
		{"asset never seen", func(a *fakeClaimAssets) {
			x := a.assets["a-1"]
			x.LastSeen = time.Time{}
			a.assets["a-1"] = x
		}, note.CheckUnknown, "not seen in recent syncs"},
		{"inventory read fails", func(a *fakeClaimAssets) { a.getErr["a-1"] = errors.New("pg down") }, note.CheckUnknown, "could not be read"},
		{"fix location read fails", func(a *fakeClaimAssets) { a.fixErr["a-1"] = errors.New("ch down") }, note.CheckUnknown, "could not be read"},
		{"fix location unknown without an error", func(a *fakeClaimAssets) { a.fixes["a-1"] = asset.FixLocation{Known: false} }, note.CheckUnknown, "could not be read"},
		{"no repo evidence at all", func(a *fakeClaimAssets) { a.fixes["a-1"] = asset.FixLocation{Known: true} }, note.CheckUnobserved, noEvidence},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, store, assets := newRecheckFixture()
			store.claims = []note.Note{claimOn("c1", "a-1")}
			assets.assets["a-1"] = liveAsset("a-1")
			assets.fixes["a-1"] = fixAt("acme/infra")
			tc.setup(assets)

			require.NoError(t, recheck(t, w), "a failed read is a state, not a failed job")
			got := store.checks["c1"]
			require.Equal(t, tc.state, got.State)
			require.Contains(t, got.Reason, tc.why)
		})
	}
}

func TestNoteClaimRecheck_AnOutageIsUnknownAndRecovers(t *testing.T) {
	w, store, assets := newRecheckFixture()
	store.claims = []note.Note{claimOn("c1", "a-1")}
	assets.assets["a-1"] = liveAsset("a-1")
	assets.fixes["a-1"] = fixAt("acme/infra")
	require.NoError(t, recheck(t, w))
	require.Equal(t, note.CheckFresh, store.checks["c1"].State)

	advance(time.Hour)
	assets.fixErr["a-1"] = errors.New("ch down")
	require.NoError(t, recheck(t, w))
	require.Equal(t, note.CheckUnknown, store.checks["c1"].State)

	advance(time.Hour)
	delete(assets.fixErr, "a-1")
	require.NoError(t, recheck(t, w))
	require.Equal(t, note.CheckFresh, store.checks["c1"].State)
}

func TestNoteClaimRecheck_OneBadClaimDoesNotStopTheRest(t *testing.T) {
	w, store, assets := newRecheckFixture()
	store.claims = []note.Note{claimOn("c1", "bad"), claimOn("c2", "ok")}
	assets.getErr["bad"] = errors.New("boom")
	assets.assets["ok"] = liveAsset("ok")
	assets.fixes["ok"] = fixAt("acme/infra")

	require.NoError(t, recheck(t, w))
	require.Equal(t, note.CheckUnknown, store.checks["c1"].State)
	require.Equal(t, note.CheckFresh, store.checks["c2"].State)
}

func TestNoteClaimRecheck_StoreWriteFailureFailsTheJobAfterTheRest(t *testing.T) {
	w, store, assets := newRecheckFixture()
	store.claims = []note.Note{claimOn("c1", "a-1"), claimOn("c2", "a-1")}
	assets.assets["a-1"] = liveAsset("a-1")
	assets.fixes["a-1"] = fixAt("acme/infra")
	store.saveErr["c1"] = errors.New("pg down")

	err := recheck(t, w)
	require.ErrorContains(t, err, "c1")
	require.Equal(t, note.CheckFresh, store.checks["c2"].State, "the other claim is still checked")
	require.NotContains(t, store.checks, "c1")
	require.Equal(t, 1, store.pages, "a claim that cannot be saved does not loop the run")
}

func TestNoteClaimRecheck_StopsPagingAfterAFailedSave(t *testing.T) {
	w, store, assets := newRecheckFixture()
	assets.assets["a-1"] = liveAsset("a-1")
	assets.fixes["a-1"] = fixAt("acme/infra")
	for i := range claimRecheckPageSize * 2 {
		store.claims = append(store.claims, claimOn(fmt.Sprintf("c-%05d", i), "a-1"))
	}
	store.saveErr["c-00000"] = errors.New("pg down")

	require.Error(t, recheck(t, w))
	require.Equal(t, 1, store.pages, "the claim that could not be saved would head every later page, so paging stops")
	require.Len(t, store.checks, claimRecheckPageSize-1, "the rest of the first page is still checked, and nothing after it")
}

func TestNoteClaimRecheck_ListAndCheckReadFailuresFailTheJob(t *testing.T) {
	w, store, _ := newRecheckFixture()
	store.listErr = errors.New("pg down")
	require.Error(t, recheck(t, w))

	w, store, _ = newRecheckFixture()
	store.claims = []note.Note{claimOn("c1", "a-1")}
	store.checksErr = errors.New("pg down")
	require.Error(t, recheck(t, w))
	require.Empty(t, store.checks)
}

func TestNoteClaimRecheck_BoundsPagesAndReachesTheTail(t *testing.T) {
	w, store, assets := newRecheckFixture()
	assets.assets["a-1"] = liveAsset("a-1")
	assets.fixes["a-1"] = fixAt("acme/infra")
	for i := range claimRecheckPageSize + 100 {
		store.claims = append(store.claims, claimOn(fmt.Sprintf("c-%05d", i), "a-1"))
	}

	require.NoError(t, recheck(t, w))
	require.Len(t, store.checks, claimRecheckPageSize+100, "every claim is reached across pages")
	require.Equal(t, 1, assets.getCalls["a-1"], "claims on one asset share one read")

	t.Run("a run beyond the limit leaves the rest for the next run, which starts with them", func(t *testing.T) {
		w, store, assets := newRecheckFixture()
		assets.assets["a-1"] = liveAsset("a-1")
		assets.fixes["a-1"] = fixAt("acme/infra")
		for i := range 5 {
			store.claims = append(store.claims, claimOn(fmt.Sprintf("c-%d", i), "a-1"))
		}
		w.max = 2
		var order [][]string
		for range 4 {
			before := len(store.checks)
			require.NoError(t, recheck(t, w))
			require.LessOrEqual(t, len(store.checks)-before, 2, "a run checks at most the configured number")
			var got []string
			for id, c := range store.checks {
				if c.CheckedAt.Equal(recheckClock) {
					got = append(got, id)
				}
			}
			sort.Strings(got)
			order = append(order, got)
			advance(time.Hour)
		}
		require.Equal(t, [][]string{{"c-0", "c-1"}, {"c-2", "c-3"}}, order[:2], "never-checked claims first")
		require.Equal(t, []string{"c-0", "c-4"}, order[2], "the last never-checked claim, then the least recently checked")
		require.Equal(t, []string{"c-1", "c-2"}, order[3], "then the oldest checks: none is starved")
		require.Len(t, store.checks, 5)
	})
}

func TestNoteClaimRecheck_UnwiredIsANoOp(t *testing.T) {
	require.NoError(t, recheck(t, &NoteClaimRecheckWorker{}))
}

func TestClaimsRecheckLane(t *testing.T) {
	require.Equal(t, queueClaims, NoteClaimRecheckArgs{}.InsertOpts().Queue)
	require.Equal(t, claimsWorkers, queueWorkerCounts[queueClaims])
	require.Equal(t, time.Hour, noteClaimRecheckInterval)
	require.Equal(t, noteClaimRecheckInterval*3, note.CheckFreshWithin, "a claim stays answerable through two missed runs")
}
