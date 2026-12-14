package jobs

import (
	"context"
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
	claims    []note.Note
	checks    map[string]note.AnchorCheck
	saveErr   map[string]error
	listErr   error
	checksErr error
	pages     int
}

func (f *fakeClaimStore) ClaimsToRecheck(_ context.Context, after string, limit int) ([]note.Note, error) {
	f.pages++
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []note.Note
	for _, c := range f.claims {
		if c.ID > after {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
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
	assets   map[string]asset.Asset
	getErr   map[string]error
	fixes    map[string]asset.FixLocation
	fixErr   map[string]error
	getCalls map[string]int
}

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

func newRecheckFixture() (*NoteClaimRecheckWorker, *fakeClaimStore, *fakeClaimAssets) {
	store := &fakeClaimStore{checks: map[string]note.AnchorCheck{}, saveErr: map[string]error{}}
	assets := &fakeClaimAssets{
		assets: map[string]asset.Asset{}, getErr: map[string]error{}, fixes: map[string]asset.FixLocation{},
		fixErr: map[string]error{}, getCalls: map[string]int{},
	}
	w := &NoteClaimRecheckWorker{claims: store, assets: assets, now: func() time.Time { return recheckNow }}
	return w, store, assets
}

func claimOn(id, assetID string) note.Note {
	return note.Note{ID: id, SubjectKind: note.SubjectAsset, SubjectID: assetID, Relation: note.RelationDeploysFrom}
}

func liveAsset(id string) asset.Asset {
	return asset.Asset{ID: id, LastSeen: recheckNow.Add(-time.Hour)}
}

func fixAt(repo string) asset.FixLocation {
	return asset.FixLocation{
		Known:  true,
		Repos:  []asset.FixRepo{{Repo: repo, Path: "main.tf", Codeowners: asset.CodeownersMatched, Team: "payments"}},
		Winner: &asset.FixWinner{Team: "payments"},
	}
}

func recheck(t *testing.T, w *NoteClaimRecheckWorker) error {
	t.Helper()
	return w.Work(context.Background(), &river.Job[NoteClaimRecheckArgs]{})
}

func TestNoteClaimRecheck_BaselineThenFreshThenChanged(t *testing.T) {
	w, store, assets := newRecheckFixture()
	store.claims = []note.Note{claimOn("c1", "a-1")}
	assets.assets["a-1"] = liveAsset("a-1")
	assets.fixes["a-1"] = fixAt("acme/infra")

	require.NoError(t, recheck(t, w))
	first := store.checks["c1"]
	require.Equal(t, note.CheckFresh, first.State, "the first check is the baseline")
	require.NotEmpty(t, first.BaselineFingerprint)
	require.Equal(t, first.BaselineFingerprint, first.CurrentFingerprint)
	require.Equal(t, recheckNow, first.CheckedAt)

	require.NoError(t, recheck(t, w))
	require.Equal(t, note.CheckFresh, store.checks["c1"].State)

	assets.fixes["a-1"] = fixAt("acme/moved")
	require.NoError(t, recheck(t, w))
	moved := store.checks["c1"]
	require.Equal(t, note.CheckChanged, moved.State)
	require.Equal(t, first.BaselineFingerprint, moved.BaselineFingerprint)
	require.Equal(t, recheckNow, moved.ChangedAt)

	assets.fixes["a-1"] = fixAt("acme/infra")
	require.NoError(t, recheck(t, w))
	require.Equal(t, note.CheckFresh, store.checks["c1"].State, "it reads fresh again once the graph matches the baseline")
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
			require.Empty(t, got.CurrentFingerprint)
			require.Empty(t, got.BaselineFingerprint, "unread evidence is never a baseline")
		})
	}
}

func TestNoteClaimRecheck_KeepsBaselineThroughAnOutage(t *testing.T) {
	w, store, assets := newRecheckFixture()
	store.claims = []note.Note{claimOn("c1", "a-1")}
	assets.assets["a-1"] = liveAsset("a-1")
	assets.fixes["a-1"] = fixAt("acme/infra")
	require.NoError(t, recheck(t, w))
	baseline := store.checks["c1"].BaselineFingerprint

	assets.fixErr["a-1"] = errors.New("ch down")
	require.NoError(t, recheck(t, w))
	require.Equal(t, note.CheckUnknown, store.checks["c1"].State)
	require.Equal(t, baseline, store.checks["c1"].BaselineFingerprint)

	delete(assets.fixErr, "a-1")
	assets.fixes["a-1"] = fixAt("acme/moved")
	require.NoError(t, recheck(t, w))
	require.Equal(t, note.CheckChanged, store.checks["c1"].State, "a move during the outage is still caught")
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
}

func TestNoteClaimRecheck_ListAndCheckReadFailuresFailTheJob(t *testing.T) {
	w, store, _ := newRecheckFixture()
	store.listErr = errors.New("pg down")
	require.Error(t, recheck(t, w))

	w, store, _ = newRecheckFixture()
	store.claims = []note.Note{claimOn("c1", "a-1")}
	store.checksErr = errors.New("pg down")
	require.Error(t, recheck(t, w), "without the previous checks a baseline could be overwritten")
	require.Empty(t, store.checks)
}

func TestNoteClaimRecheck_BoundsAndPages(t *testing.T) {
	w, store, assets := newRecheckFixture()
	assets.assets["a-1"] = liveAsset("a-1")
	assets.fixes["a-1"] = fixAt("acme/infra")
	for i := range claimRecheckPageSize + 100 {
		store.claims = append(store.claims, claimOn(fmt.Sprintf("c-%05d", i), "a-1"))
	}

	require.NoError(t, recheck(t, w))
	require.Len(t, store.checks, claimRecheckPageSize+100, "every claim is reached across pages")
	require.Equal(t, 1, assets.getCalls["a-1"], "claims on one asset share one read")

	w, store, assets = newRecheckFixture()
	assets.assets["a-1"] = liveAsset("a-1")
	assets.fixes["a-1"] = fixAt("acme/infra")
	for i := range 20 {
		store.claims = append(store.claims, claimOn(fmt.Sprintf("c-%05d", i), "a-1"))
	}
	w.max = 7
	require.NoError(t, recheck(t, w))
	require.Len(t, store.checks, 7, "a run checks at most the configured number")
}

func TestNoteClaimRecheck_UnwiredIsANoOp(t *testing.T) {
	require.NoError(t, recheck(t, &NoteClaimRecheckWorker{}))
}

func TestFixFingerprint(t *testing.T) {
	base := asset.FixLocation{
		Known: true,
		Repos: []asset.FixRepo{
			{Repo: "a/x", Path: "p", Codeowners: asset.CodeownersMatched, Team: "t1", Confidence: "high", Source: "rule1"},
			{Repo: "b/y", Codeowners: asset.CodeownersAbsent},
		},
		Winner: &asset.FixWinner{Team: "t1", Evidence: "e"},
	}
	fp := fixFingerprint(base)
	require.Len(t, fp, 64)

	reordered := base
	reordered.Repos = []asset.FixRepo{base.Repos[1], base.Repos[0]}
	require.Equal(t, fp, fixFingerprint(reordered), "candidate order alone is not a change")

	noise := base
	noise.Repos = []asset.FixRepo{{Repo: "a/x", Path: "p", Codeowners: asset.CodeownersMatched, Team: "t1", Confidence: "low", Source: "other"}, base.Repos[1]}
	noise.Winner = &asset.FixWinner{Team: "t1", Evidence: "different words"}
	require.Equal(t, fp, fixFingerprint(noise), "confidence, rule and evidence text are not part of the fingerprint")

	for name, mutate := range map[string]func(*asset.FixLocation){
		"repo": func(f *asset.FixLocation) {
			f.Repos = []asset.FixRepo{{Repo: "a/z", Path: "p", Codeowners: asset.CodeownersMatched, Team: "t1"}, base.Repos[1]}
		},
		"path": func(f *asset.FixLocation) {
			f.Repos = []asset.FixRepo{{Repo: "a/x", Path: "q", Codeowners: asset.CodeownersMatched, Team: "t1"}, base.Repos[1]}
		},
		"codeowners": func(f *asset.FixLocation) {
			f.Repos = []asset.FixRepo{{Repo: "a/x", Path: "p", Codeowners: asset.CodeownersUnknown, Team: "t1"}, base.Repos[1]}
		},
		"team": func(f *asset.FixLocation) {
			f.Repos = []asset.FixRepo{{Repo: "a/x", Path: "p", Codeowners: asset.CodeownersMatched, Team: "t2"}, base.Repos[1]}
		},
		"winner":    func(f *asset.FixLocation) { f.Winner = &asset.FixWinner{Team: "t9"} },
		"no winner": func(f *asset.FixLocation) { f.Winner = nil },
		"fewer":     func(f *asset.FixLocation) { f.Repos = base.Repos[:1] },
	} {
		changed := base
		mutate(&changed)
		require.NotEqual(t, fp, fixFingerprint(changed), name)
	}
}

func TestClaimsRecheckLane(t *testing.T) {
	require.Equal(t, queueClaims, NoteClaimRecheckArgs{}.InsertOpts().Queue)
	require.Equal(t, claimsWorkers, queueWorkerCounts[queueClaims])
	require.Equal(t, time.Hour, noteClaimRecheckInterval)
	require.Equal(t, noteClaimRecheckInterval*3, note.CheckFreshWithin, "a claim stays answerable through two missed runs")
}
