package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/note"
)

type fakeContextClaims struct {
	synced   []note.SyncedRepo
	applied  []note.RepoContext
	retired  []string
	applyErr map[string]error
	listErr  error
}

func (f *fakeContextClaims) ApplyRepoContext(_ context.Context, rc note.RepoContext) (note.SyncResult, error) {
	if err := f.applyErr[rc.Repo]; err != nil {
		return note.SyncResult{}, err
	}
	f.applied = append(f.applied, rc)
	if rc.State == note.ContextAbsent {
		return note.SyncResult{Retired: 1}, nil
	}
	return note.SyncResult{Added: len(rc.Claims)}, nil
}

func (f *fakeContextClaims) RetireRepoContext(_ context.Context, repo string) (note.SyncResult, error) {
	f.retired = append(f.retired, repo)
	return note.SyncResult{Retired: 1}, nil
}

func (f *fakeContextClaims) SyncedRepos(context.Context) ([]note.SyncedRepo, error) {
	return f.synced, f.listErr
}

// syncedRepos names repos that have claims, spelled as given and keyed in lower case.
func syncedRepos(names ...string) []note.SyncedRepo {
	out := make([]note.SyncedRepo, len(names))
	for i, n := range names {
		out[i] = note.SyncedRepo{Ref: strings.ToLower(n), Name: n, ID: "node-" + n}
	}
	return out
}

type fakeContextRepos struct {
	listed  []asset.Asset
	byID    map[string]asset.Asset
	lookup  map[string]error
	listErr error
	looked  []string
}

func (f *fakeContextRepos) ListByType(context.Context, string, int) ([]asset.Asset, error) {
	return f.listed, f.listErr
}

func (f *fakeContextRepos) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	f.looked = append(f.looked, id)
	if err := f.lookup[id]; err != nil {
		return asset.Asset{}, err
	}
	a, ok := f.byID[id]
	if !ok {
		return asset.Asset{}, asset.ErrNotFound
	}
	return a, nil
}

func contextRepo(id, state string, seen time.Time, extra map[string]string) asset.Asset {
	meta := map[string]string{asset.MetaContextFile: state}
	for k, v := range extra {
		meta[k] = v
	}
	return asset.Asset{ID: id, Type: "github_repo", Metadata: meta, LastSeen: seen}
}

const syncClaimsJSON = `[{"relation":"runbook","subject_kind":"repo","subject_id":"acme/net","value":{"url":"https://wiki.example.com/net"}}]`

func runContextSync(t *testing.T, c *fakeContextClaims, r *fakeContextRepos) error {
	t.Helper()
	w := NewNoteContextSyncWorker(c, r)
	w.now = func() time.Time { return recheckNow }
	return w.Work(context.Background(), &river.Job[NoteContextSyncArgs]{})
}

func TestNoteContextSync_AFileThatWasReadIsApplied(t *testing.T) {
	c := &fakeContextClaims{}
	r := &fakeContextRepos{listed: []asset.Asset{
		contextRepo("Acme/Net", asset.ContextFilePresent, recheckNow.Add(-time.Hour), map[string]string{
			asset.MetaContextSHA: "sha1", asset.MetaContextClaims: syncClaimsJSON,
		}),
		contextRepo("acme/other", asset.ContextFileAbsent, recheckNow, nil),
	}}
	require.NoError(t, runContextSync(t, c, r))
	require.Len(t, c.applied, 1, "an absent file of a repo with no claims needs nothing")
	got := c.applied[0]
	require.Equal(t, "acme/net", got.Repo)
	require.Equal(t, note.ContextPresent, got.State)
	require.Equal(t, "sha1", got.SHA)
	require.Len(t, got.Claims, 1)
	require.Equal(t, note.RelationRunbook, got.Claims[0].Relation)
	require.Empty(t, c.retired)
}

func TestNoteContextSync_AFileThatIsGoneRetiresItsClaims(t *testing.T) {
	c := &fakeContextClaims{synced: syncedRepos("acme/other", "acme/gone")}
	r := &fakeContextRepos{
		listed: []asset.Asset{contextRepo("acme/other", asset.ContextFileAbsent, recheckNow, nil)},
	}
	require.NoError(t, runContextSync(t, c, r))
	require.Equal(t, []note.RepoContext{{Repo: "acme/other", Name: "acme/other", State: note.ContextAbsent}}, c.applied, "read and found without a file")
	require.Equal(t, []string{"acme/gone"}, c.retired, "a repo no longer in the inventory")
}

// Unreadable is not deleted: whatever the sweep could not read must never retire
// a claim, only mark it unread.
func TestNoteContextSync_UnreadIsNeverRetired(t *testing.T) {
	stale := recheckNow.Add(-3 * 24 * time.Hour)
	cases := map[string]asset.Asset{
		"the sweep could not read it":      contextRepo("acme/net", asset.ContextFileUnread, recheckNow, nil),
		"the repo was not asked about":     {ID: "acme/net", Type: "github_repo", LastSeen: recheckNow},
		"the state is not one it knows":    contextRepo("acme/net", "later", recheckNow, nil),
		"the row was last seen days ago":   contextRepo("acme/net", asset.ContextFilePresent, stale, map[string]string{asset.MetaContextClaims: syncClaimsJSON}),
		"an absent file on a stale row":    contextRepo("acme/net", asset.ContextFileAbsent, stale, nil),
		"the stored claims do not decode":  contextRepo("acme/net", asset.ContextFilePresent, recheckNow, map[string]string{asset.MetaContextClaims: "{"}),
		"a present file with no timestamp": contextRepo("acme/net", asset.ContextFilePresent, time.Time{}, nil),
	}
	for name, a := range cases {
		t.Run(name, func(t *testing.T) {
			c := &fakeContextClaims{synced: syncedRepos("acme/net")}
			require.NoError(t, runContextSync(t, c, &fakeContextRepos{listed: []asset.Asset{a}}))
			require.Equal(t, []note.RepoContext{{Repo: "acme/net", State: note.ContextUnread}}, c.applied)
			require.Empty(t, c.retired)
		})
	}

	t.Run("a failed lookup of a repo missing from the listing retires nothing and fails the run", func(t *testing.T) {
		c := &fakeContextClaims{synced: syncedRepos("acme/net")}
		r := &fakeContextRepos{lookup: map[string]error{"acme/net": errors.New("clickhouse down")}}
		require.Error(t, runContextSync(t, c, r))
		require.Empty(t, c.retired)
		require.Empty(t, c.applied)
	})
	t.Run("a failed listing retires nothing and fails the run", func(t *testing.T) {
		c := &fakeContextClaims{synced: syncedRepos("acme/net")}
		require.Error(t, runContextSync(t, c, &fakeContextRepos{listErr: errors.New("clickhouse down")}))
		require.Empty(t, c.retired)
		require.Empty(t, c.applied)
	})
	t.Run("a failed read of the synced repos fails the run", func(t *testing.T) {
		c := &fakeContextClaims{listErr: errors.New("postgres down")}
		require.Error(t, runContextSync(t, c, &fakeContextRepos{}))
	})
	t.Run("one repo failing does not stop the others", func(t *testing.T) {
		c := &fakeContextClaims{applyErr: map[string]error{"acme/a": errors.New("boom")}}
		r := &fakeContextRepos{listed: []asset.Asset{
			contextRepo("acme/a", asset.ContextFilePresent, recheckNow, map[string]string{asset.MetaContextClaims: syncClaimsJSON}),
			contextRepo("acme/b", asset.ContextFilePresent, recheckNow, map[string]string{asset.MetaContextClaims: syncClaimsJSON}),
		}}
		require.ErrorContains(t, runContextSync(t, c, r), "acme/a")
		require.Len(t, c.applied, 1)
		require.Equal(t, "acme/b", c.applied[0].Repo)
	})
}

func TestNoteContextSync_ARepoBeyondTheListingIsLookedUpOnItsOwn(t *testing.T) {
	c := &fakeContextClaims{synced: syncedRepos("acme/big")}
	r := &fakeContextRepos{byID: map[string]asset.Asset{
		"acme/big": contextRepo("acme/big", asset.ContextFilePresent, recheckNow, map[string]string{asset.MetaContextClaims: syncClaimsJSON}),
	}}
	require.NoError(t, runContextSync(t, c, r))
	require.Equal(t, []string{"acme/big"}, r.looked)
	require.Len(t, c.applied, 1)
	require.Equal(t, note.ContextPresent, c.applied[0].State)
	require.Empty(t, c.retired)
}

func TestNoteContextSync_UnwiredIsANoOp(t *testing.T) {
	w := NewNoteContextSyncWorker(nil, nil)
	require.NoError(t, w.Work(context.Background(), &river.Job[NoteContextSyncArgs]{}))
}

func TestNoteContextSync_ClaimsDecodeLikeTheCollectorWroteThem(t *testing.T) {
	var claims []note.ContextClaim
	require.NoError(t, json.Unmarshal([]byte(syncClaimsJSON), &claims))
	require.Equal(t, note.SubjectRepo, claims[0].SubjectKind)
}

// A repo is looked up as GitHub spells it. Its key is lower case, so a mixed-case
// repo outside the listing must be found by its name, and one whose spelling was
// not kept is unread, never taken for gone.
func TestNoteContextSync_AMixedCaseRepoOutsideTheListingIsNotRetired(t *testing.T) {
	present := contextRepo("Acme/Mixed-Repo", asset.ContextFilePresent, recheckNow, map[string]string{
		asset.MetaContextClaims: syncClaimsJSON, asset.MetaContextRepoID: "node-1", asset.MetaContextSHA: "sha1",
	})
	c := &fakeContextClaims{synced: syncedRepos("Acme/Mixed-Repo")}
	r := &fakeContextRepos{byID: map[string]asset.Asset{"Acme/Mixed-Repo": present}}
	require.NoError(t, runContextSync(t, c, r))
	require.Equal(t, []string{"Acme/Mixed-Repo"}, r.looked, "looked up as GitHub spells it")
	require.Empty(t, c.retired)
	require.Equal(t, "acme/mixed-repo", c.applied[0].Repo)
	require.Equal(t, "Acme/Mixed-Repo", c.applied[0].Name)
	require.Equal(t, "node-1", c.applied[0].RepoID, "and with its node id")

	t.Run("a spelling that was not kept proves nothing", func(t *testing.T) {
		c := &fakeContextClaims{synced: []note.SyncedRepo{{Ref: "acme/mixed-repo"}}}
		require.NoError(t, runContextSync(t, c, &fakeContextRepos{}))
		require.Empty(t, c.retired)
		require.Equal(t, []note.RepoContext{{Repo: "acme/mixed-repo", State: note.ContextUnread}}, c.applied)
	})
}
