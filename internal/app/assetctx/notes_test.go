package assetctx

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/note"
)

type fakeNotes struct {
	notes   []note.Note
	err     error
	kind    string
	subject string
}

func (f *fakeNotes) ForSubject(_ context.Context, kind, subjectID string) ([]note.Note, error) {
	f.kind, f.subject = kind, subjectID
	return f.notes, f.err
}

func TestInvestigate_Notes(t *testing.T) {
	created := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	rows := []note.Note{
		{ID: "n1", Body: "public on purpose", Author: "ana@example.com", AuthorKind: note.AuthorPerson, Status: note.StatusConfirmed,
			CreatedAt: created, ExpiresAt: created.Add(24 * time.Hour)},
		{ID: "n2", Body: "owned by data", Author: "mcp:bot@example.com", AuthorKind: note.AuthorAgent, Status: note.StatusProposed,
			CreatedAt: created, ExpiresAt: created.Add(48 * time.Hour)},
	}

	t.Run("notes are present and read by asset id", func(t *testing.T) {
		reader := &fakeNotes{notes: rows}
		out := NewService(fakeBlast{a: testAsset}, assetFindingsByID()).WithNotes(reader).
			Investigate(context.Background(), testAsset, match, 20)
		require.Equal(t, true, out["notes_known"])
		require.Equal(t, note.SubjectAsset, reader.kind)
		require.Equal(t, testAsset.ID, reader.subject)
		views, ok := out["notes"].([]note.View)
		require.True(t, ok)
		require.Len(t, views, 2)
		require.Equal(t, "proposed", views[1].Status)

		b, err := json.Marshal(out["notes"])
		require.NoError(t, err)
		var got []map[string]any
		require.NoError(t, json.Unmarshal(b, &got))
		require.Equal(t, "n1", got[0]["id"])
		require.Equal(t, "public on purpose", got[0]["body"])
		require.Equal(t, "person", got[0]["author_kind"])
		require.Equal(t, "2026-10-02T00:00:00Z", got[0]["expires_at"])
	})
	t.Run("an asset with no notes is known and empty", func(t *testing.T) {
		out := NewService(fakeBlast{a: testAsset}, assetFindingsByID()).WithNotes(&fakeNotes{}).
			Investigate(context.Background(), testAsset, match, 20)
		require.Equal(t, true, out["notes_known"])
		require.Equal(t, []note.View{}, out["notes"])
	})
	t.Run("a failed read is unknown with no notes", func(t *testing.T) {
		out := NewService(fakeBlast{a: testAsset}, assetFindingsByID()).WithNotes(&fakeNotes{err: errors.New("pg down")}).
			Investigate(context.Background(), testAsset, match, 20)
		require.Equal(t, false, out["notes_known"])
		require.NotContains(t, out, "notes")
		require.NotEmpty(t, out["notes_reason"])
		require.Equal(t, true, out["findings_known"], "a notes failure does not fail the rest of the bundle")
	})
	t.Run("no reader wired is unknown with no notes", func(t *testing.T) {
		out := NewService(fakeBlast{a: testAsset}, assetFindingsByID()).
			Investigate(context.Background(), testAsset, match, 20)
		require.Equal(t, false, out["notes_known"])
		require.NotContains(t, out, "notes")
	})
	t.Run("notes do not enter the summary", func(t *testing.T) {
		with := NewService(fakeBlast{a: testAsset}, assetFindingsByID()).WithNotes(&fakeNotes{notes: rows}).
			Investigate(context.Background(), testAsset, match, 20)
		without := NewService(fakeBlast{a: testAsset}, assetFindingsByID()).
			Investigate(context.Background(), testAsset, match, 20)
		require.Equal(t, without["investigation_summary"], with["investigation_summary"])
	})
}
