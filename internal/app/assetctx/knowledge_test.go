package assetctx

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/alertctx"
	"github.com/vulngraph/vulngraph/internal/app/note"
)

type fakeKnowledge struct {
	block     *note.Knowledge
	err       error
	assetID   string
	accountID string
}

func (f *fakeKnowledge) KnowledgeFor(_ context.Context, assetID, accountID string, _ []string) (*note.Knowledge, error) {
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
