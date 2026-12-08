package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/note"
)

type fakeNoteWriter struct {
	got   note.NewNote
	calls int
	err   error
}

func (f *fakeNoteWriter) Add(_ context.Context, in note.NewNote) (note.Note, error) {
	f.calls++
	f.got = in
	if f.err != nil {
		return note.Note{}, f.err
	}
	return note.Note{
		ID: "n1", SubjectKind: in.SubjectKind, SubjectID: in.SubjectID, Body: in.Body, Author: in.Author,
		AuthorKind: note.AuthorAgent, Status: note.StatusProposed, ExpiresAt: in.ExpiresAt,
	}, nil
}

func noteHandler(w NoteWriter) *Handler { return newHandler().WithNotes(w) }

func addNoteCall(args string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add_note","arguments":` + args + `}}`
}

func TestAddNote_StoresAProposedNote(t *testing.T) {
	w := &fakeNoteWriter{}
	resp := rpcCtx(t, adminCtx(), noteHandler(w), addNoteCall(
		`{"subject_kind":"asset","subject_id":"a-1","body":"public on purpose","expires_in_days":30}`))
	require.Nil(t, resp.Error)

	require.Equal(t, 1, w.calls)
	require.True(t, w.got.Agent, "an MCP note is always written as an agent's, so it is stored proposed")
	require.Equal(t, "mcp:a@b.example", w.got.Author)
	require.Equal(t, "asset", w.got.SubjectKind)
	require.Equal(t, "a-1", w.got.SubjectID)
	require.Equal(t, "public on purpose", w.got.Body)
	require.WithinDuration(t, time.Now().Add(30*24*time.Hour), w.got.ExpiresAt, time.Minute)

	text := resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	require.Contains(t, text, `"status":"proposed"`)
	require.Contains(t, text, `"author_kind":"agent"`)
}

func TestAddNote_ExpiryDaysAreOneToThirty(t *testing.T) {
	for _, tc := range []struct {
		days string
		ok   bool
	}{
		{`0`, false}, {`-1`, false}, {`31`, false}, {`365`, false}, {`"x"`, false}, {`1`, true}, {`30`, true},
	} {
		t.Run(tc.days, func(t *testing.T) {
			w := &fakeNoteWriter{}
			resp := rpcCtx(t, adminCtx(), noteHandler(w), addNoteCall(
				`{"subject_kind":"finding","subject_id":"f1","body":"b","expires_in_days":`+tc.days+`}`))
			if tc.ok {
				require.Nil(t, resp.Error)
				require.Equal(t, 1, w.calls)
				return
			}
			require.NotNil(t, resp.Error)
			require.Equal(t, codeInvalidParams, resp.Error.Code)
			require.Zero(t, w.calls)
		})
	}
	w := &fakeNoteWriter{}
	resp := rpcCtx(t, adminCtx(), noteHandler(w), addNoteCall(`{"subject_kind":"finding","subject_id":"f1","body":"b"}`))
	require.NotNil(t, resp.Error, "expires_in_days is required")
	require.Equal(t, codeInvalidParams, resp.Error.Code)
	require.Zero(t, w.calls)
}

func TestAddNote_DomainValidationIsInvalidParams(t *testing.T) {
	for _, err := range noteInputErrors {
		w := &fakeNoteWriter{err: err}
		resp := rpcCtx(t, adminCtx(), noteHandler(w), addNoteCall(
			`{"subject_kind":"asset","subject_id":"a-1","body":"b","expires_in_days":7}`))
		require.NotNil(t, resp.Error, err.Error())
		require.Equal(t, codeInvalidParams, resp.Error.Code, err.Error())
	}
}

func TestAddNote_OversizedSubjectIDIsInvalidParams(t *testing.T) {
	resp := rpcCtx(t, adminCtx(), noteHandler(note.NewService(nil)), addNoteCall(
		`{"subject_kind":"asset","subject_id":"`+strings.Repeat("a", note.MaxSubjectIDBytes+1)+`","body":"b","expires_in_days":7}`))
	require.NotNil(t, resp.Error)
	require.Equal(t, codeInvalidParams, resp.Error.Code)
}

func TestAddNote_RefusesNonAdminAndAnonymous(t *testing.T) {
	for name, ctx := range map[string]context.Context{"viewer": viewerCtx(), "anonymous": context.Background()} {
		t.Run(name, func(t *testing.T) {
			w := &fakeNoteWriter{}
			resp := rpcCtx(t, ctx, noteHandler(w), addNoteCall(
				`{"subject_kind":"asset","subject_id":"a-1","body":"b","expires_in_days":7}`))
			require.NotNil(t, resp.Error)
			require.Equal(t, codeForbidden, resp.Error.Code)
			require.Zero(t, w.calls, "the service must never be called")
		})
	}
}

func TestAddNote_DescriptionSaysContextOnlyAndUnconfirmed(t *testing.T) {
	h := noteHandler(&fakeNoteWriter{})
	tl := h.tools["add_note"]
	b, err := json.Marshal(tl)
	require.NoError(t, err)
	desc := strings.ToLower(string(b))
	require.Contains(t, desc, "context only")
	require.Contains(t, desc, "unconfirmed until a person confirms")
}
