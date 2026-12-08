package findingctx

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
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

func TestContext_Notes(t *testing.T) {
	find := fakeFindings{f: finding.Finding{ID: "f1"}}
	created := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	rows := []note.Note{{
		ID: "n1", Body: "accepted by the owning team", Author: "ana@example.com", AuthorKind: note.AuthorPerson,
		Status: note.StatusConfirmed, CreatedAt: created, ExpiresAt: created.Add(24 * time.Hour),
	}}

	t.Run("read through by finding id", func(t *testing.T) {
		reader := &fakeNotes{notes: rows}
		fc, err := svc(find, fakeReason{}, fakeFactors{}).WithNotes(reader).Context(context.Background(), "f1")
		require.NoError(t, err)
		require.True(t, fc.NotesKnown)
		require.Len(t, fc.Notes, 1)
		require.Equal(t, "accepted by the owning team", fc.Notes[0].Body)
		require.Equal(t, note.SubjectFinding, reader.kind)
		require.Equal(t, "f1", reader.subject)
	})
	t.Run("read failure is unknown, not no notes", func(t *testing.T) {
		fc, err := svc(find, fakeReason{}, fakeFactors{}).WithNotes(&fakeNotes{err: errors.New("pg down")}).
			Context(context.Background(), "f1")
		require.NoError(t, err, "a notes read failure must not fail the detail view")
		require.False(t, fc.NotesKnown)
		require.Nil(t, fc.Notes)
	})
	t.Run("not wired is unknown", func(t *testing.T) {
		fc, err := svc(find, fakeReason{}, fakeFactors{}).Context(context.Background(), "f1")
		require.NoError(t, err)
		require.False(t, fc.NotesKnown)
		require.Nil(t, fc.Notes)
	})
	t.Run("notes leave suppression untouched", func(t *testing.T) {
		fc, err := svc(find, fakeReason{}, fakeFactors{}).WithNotes(&fakeNotes{notes: rows}).Context(context.Background(), "f1")
		require.NoError(t, err)
		require.False(t, fc.SuppressionKnown)
		require.False(t, fc.Suppression.Suppressed)
	})
}

func TestToResponse_Notes(t *testing.T) {
	created := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	fc := FindingContext{NotesKnown: true, Notes: note.Views([]note.Note{{
		ID: "n1", Body: "unconfirmed claim", Author: "mcp:bot@example.com", AuthorKind: note.AuthorAgent,
		Status: note.StatusProposed, CreatedAt: created, ExpiresAt: created.Add(24 * time.Hour),
	}})}
	fc.Finding = finding.Finding{ID: "f1"}

	b, err := json.Marshal(toResponse(fc))
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal(b, &got))
	require.Equal(t, true, got["notes_known"])
	notes, _ := got["notes"].([]any)
	require.Len(t, notes, 1)
	n, _ := notes[0].(map[string]any)
	require.Equal(t, "n1", n["id"])
	require.Equal(t, "unconfirmed claim", n["body"])
	require.Equal(t, "mcp:bot@example.com", n["author"])
	require.Equal(t, "agent", n["author_kind"])
	require.Equal(t, "proposed", n["status"])
	require.Equal(t, "2026-10-01T00:00:00Z", n["created_at"])
	require.Equal(t, "2026-10-02T00:00:00Z", n["expires_at"])

	// An unread notes list is spelled notes_known=false with no notes key.
	b, err = json.Marshal(toResponse(FindingContext{}))
	require.NoError(t, err)
	got = map[string]any{}
	require.NoError(t, json.Unmarshal(b, &got))
	require.Equal(t, false, got["notes_known"])
	require.NotContains(t, got, "notes")
}
