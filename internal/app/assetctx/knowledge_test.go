package assetctx

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/alertctx"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type fakeKnowledge struct {
	block     *note.Knowledge
	err       error
	assetID   string
	accountID string
}

func (f *fakeKnowledge) KnowledgeFor(_ context.Context, assetID, accountID string, _ []note.RepoCandidate) (*note.Knowledge, error) {
	f.assetID, f.accountID = assetID, accountID
	return f.block, f.err
}

func TestInvestigate_Knowledge(t *testing.T) {
	investigate := func(k Knowledge) map[string]any {
		svc := NewService(fakeBlast{a: testAsset}, assetFindingsByID())
		if k != nil {
			svc.WithKnowledge(k)
		}
		return svc.Investigate(context.Background(), testAsset, alertctx.Match{}, 10)
	}

	t.Run("the block is read by asset id and account", func(t *testing.T) {
		reader := &fakeKnowledge{block: &note.Knowledge{Known: true, WithheldKnown: true, WithheldReason: note.WithheldReason}}
		out := investigate(reader)
		require.Equal(t, reader.block, out["knowledge"])
		require.Equal(t, testAsset.ID, reader.assetID)
		require.Equal(t, testAsset.AccountID, reader.accountID)
	})
	t.Run("nothing to show leaves the key out", func(t *testing.T) {
		require.NotContains(t, investigate(&fakeKnowledge{}), "knowledge")
	})
	t.Run("a failed read is known false with no claims, and the rest returns", func(t *testing.T) {
		out := investigate(&fakeKnowledge{err: errors.New("pg down")})
		require.Equal(t, note.UnknownKnowledge("the declared knowledge could not be read"), out["knowledge"])
		require.Equal(t, true, out["findings_known"])
	})
	t.Run("no reader wired is known false", func(t *testing.T) {
		block, ok := investigate(nil)["knowledge"].(*note.Knowledge)
		require.True(t, ok)
		require.False(t, block.Known)
		require.Empty(t, block.Claims)
	})
}

type fakeFixLocations struct {
	fl  asset.FixLocation
	err error
}

func (f fakeFixLocations) FixLocation(context.Context, asset.Asset, []string) (asset.FixLocation, error) {
	return f.fl, f.err
}

type recordingKnowledge struct {
	fakeKnowledge
	repos []note.RepoCandidate
}

func (r *recordingKnowledge) KnowledgeFor(ctx context.Context, assetID, accountID string, repos []note.RepoCandidate) (*note.Knowledge, error) {
	r.repos = repos
	return r.fakeKnowledge.KnowledgeFor(ctx, assetID, accountID, repos)
}

func TestInvestigate_KnowledgeCarriesTheDeclaringRepos(t *testing.T) {
	investigate := func(ctx context.Context, k Knowledge, f FixLocations) map[string]any {
		svc := NewService(fakeBlast{a: testAsset}, assetFindingsByID()).WithKnowledge(k)
		if f != nil {
			svc.WithFixLocations(f, nil)
		}
		return svc.Investigate(ctx, testAsset, alertctx.Match{}, 10)
	}
	known := fakeFixLocations{fl: asset.FixLocation{Known: true, Repos: []asset.FixRepo{{Repo: "acme/infra"}, {Repo: "acme/modules"}}}}

	t.Run("the repos the fix location names are asked about", func(t *testing.T) {
		k := &recordingKnowledge{}
		investigate(context.Background(), k, known)
		require.Equal(t, []note.RepoCandidate{{Name: "acme/infra", Strongest: true}, {Name: "acme/modules", Strongest: true}}, k.repos)
	})
	t.Run("a fix location that cannot be read is said so, even with no other claim", func(t *testing.T) {
		for name, f := range map[string]fakeFixLocations{
			"an error":      {err: errors.New("ch down")},
			"not measured":  {fl: asset.FixLocation{Known: false, Reason: "unreadable"}},
			"error + known": {fl: asset.FixLocation{Known: true}, err: errors.New("x")},
		} {
			out := investigate(context.Background(), &recordingKnowledge{}, f)
			block, ok := out["knowledge"].(*note.Knowledge)
			require.True(t, ok, name)
			require.True(t, block.RepoClaimsUnknown, name)
		}
	})
	t.Run("a fix location with no repos is a known nothing", func(t *testing.T) {
		out := investigate(context.Background(), &recordingKnowledge{}, fakeFixLocations{fl: asset.FixLocation{Known: true}})
		require.NotContains(t, out, "knowledge")
	})
	t.Run("an account-limited caller gets no repos and no fix location read", func(t *testing.T) {
		sc, ok := estatescope.New([]string{"111"})
		require.True(t, ok)
		k := &recordingKnowledge{}
		out := investigate(estatescope.With(context.Background(), sc), k, fakeFixLocations{err: errors.New("must not be read")})
		require.Empty(t, k.repos)
		require.NotContains(t, out, "knowledge", "and no claim that the repos could not be read")
	})
}
