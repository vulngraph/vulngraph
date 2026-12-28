package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/note"
)

// fakeNotes records the arguments of each read so a test can show what reached the service.
type fakeNotes struct {
	notes   []note.Note
	rows    []note.Evaluated
	next    string
	page    note.SuggestionPage
	gaps    note.GapListing
	err     error
	called  *[]string
	gotArgs *[]any
}

func (f fakeNotes) record(name string, args ...any) {
	*f.called = append(*f.called, name)
	*f.gotArgs = args
}

func (f fakeNotes) ForSubject(_ context.Context, kind, id string) ([]note.Note, error) {
	f.record("ForSubject", kind, id)
	return f.notes, f.err
}

func (f fakeNotes) ListByRelation(_ context.Context, relation, kind, id string) ([]note.Evaluated, error) {
	f.record("ListByRelation", relation, kind, id)
	return f.rows, f.err
}

func (f fakeNotes) ListRelationPage(_ context.Context, relation, kind, id, cursor string, limit int) ([]note.Evaluated, string, error) {
	f.record("ListRelationPage", relation, kind, id, cursor, limit)
	return f.rows, f.next, f.err
}

func (f fakeNotes) ListClaims(_ context.Context, kind, id, cursor string, limit int) ([]note.Evaluated, string, error) {
	f.record("ListClaims", kind, id, cursor, limit)
	return f.rows, f.next, f.err
}

func (f fakeNotes) Suggestions(_ context.Context, after string, limit int) (note.SuggestionPage, error) {
	f.record("Suggestions", after, limit)
	return f.page, f.err
}

func (f fakeNotes) Gaps(context.Context) (note.GapListing, error) {
	f.record("Gaps")
	return f.gaps, f.err
}

func newFakeNotes() fakeNotes {
	return fakeNotes{called: &[]string{}, gotArgs: &[]any{}}
}

func sampleNote() note.Note {
	at := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	return note.Note{
		ID: "n1", SubjectKind: "asset", SubjectID: "a1", Body: "owned by payments", Author: "mcp:a@b.example", AuthorKind: "agent",
		Status: note.StatusProposed, CreatedAt: at, ExpiresAt: at.Add(24 * time.Hour),
	}
}

func sampleClaim() note.Evaluated {
	n := sampleNote()
	n.ID, n.Relation, n.Status, n.SubjectKind = "n2", note.RelationRunbook, note.StatusConfirmed, "estate"
	n.Value = json.RawMessage(`{"url":"https://runbooks.example/payments"}`)
	return note.Evaluated{Note: n, Use: "answer"}
}

func sampleSuggestion() note.Suggestion {
	return note.Suggestion{
		Account: "111", Relation: note.RelationDeploysFrom, Value: json.RawMessage(`{"repo":"org/infra"}`), Matching: 9, Total: 10,
		Exceptions: []note.SuggestionException{{AssetID: "a2", Repo: "org/other"}},
	}
}

func notesHandler(f fakeNotes) *Handler { return newHandler().WithNoteReads(f) }

// ── list_notes ───────────────────────────────────────────────────────────────

func TestListNotes_PlainNotesMatchRESTAndAreMarkedUnconfirmed(t *testing.T) {
	f := newFakeNotes()
	f.notes = []note.Note{sampleNote()}
	h := notesHandler(f)

	got := fencedBody(t, callTool(t, viewerCtx(), h, "list_notes", map[string]any{"subject_kind": "asset", "subject_id": "a1"}))
	want := note.NewResponse(note.Evaluated{Note: f.notes[0]}, false)
	require.Equal(t, asMap(t, map[string]any{"notes": []note.Response{want}, "count": 1, "truncated": false}), got)
	require.Equal(t, []string{"ForSubject"}, *f.called)
	require.Equal(t, []any{"asset", "a1"}, *f.gotArgs)
	require.Equal(t, "proposed", got["notes"].([]any)[0].(map[string]any)["status"], "a proposed note says so")
}

func TestListNotes_ByRelationAndAllClaims(t *testing.T) {
	f := newFakeNotes()
	f.rows = []note.Evaluated{sampleClaim()}
	f.next = "cursor-2"
	h := notesHandler(f)

	got := fencedBody(t, callTool(t, viewerCtx(), h, "list_notes", map[string]any{"relation": "runbook", "subject_kind": "estate"}))
	require.Equal(t, []string{"ListRelationPage"}, *f.called)
	require.Equal(t, []any{"runbook", "estate", "", "", note.MaxListRows}, *f.gotArgs)
	require.Equal(t, "cursor-2", got["next_cursor"])
	require.Equal(t, true, got["truncated"])
	require.Equal(t, "answer", got["notes"].([]any)[0].(map[string]any)["use"])

	got = fencedBody(t, callTool(t, viewerCtx(), h, "list_notes", map[string]any{"claims": "all", "limit": 5, "cursor": "cursor-1"}))
	require.Equal(t, "ListClaims", (*f.called)[1])
	require.Equal(t, []any{"", "", "cursor-1", 5}, *f.gotArgs)
	require.Equal(t, "cursor-2", got["next_cursor"])

	callTool(t, viewerCtx(), h, "list_notes", map[string]any{"claims": "all"})
	require.Equal(t, []any{"", "", "", note.DefaultListLimit}, *f.gotArgs, "the REST default page size")
}

func TestListNotes_ProposalDetailIsForAnAdminSessionOnly(t *testing.T) {
	f := newFakeNotes()
	n := sampleClaim()
	n.Status = note.StatusProposed
	n.Evidence = []note.Evidence{{Kind: "asset", ID: "a1"}}
	f.rows = []note.Evaluated{n}
	h := notesHandler(f)
	args := map[string]any{"claims": "all"}

	asKey := auth.ContextWithAPIKey(adminCtx(), auth.APIKeyRecord{ID: "k1", UserID: "u1", Scope: "read"})
	for name, ctx := range map[string]context.Context{"viewer": viewerCtx(), "admin api key": asKey} {
		row := fencedBody(t, callTool(t, ctx, h, "list_notes", args))["notes"].([]any)[0].(map[string]any)
		require.NotContains(t, row, "evidence", name)
	}
	row := fencedBody(t, callTool(t, adminCtx(), h, "list_notes", args))["notes"].([]any)[0].(map[string]any)
	require.Contains(t, row, "evidence", "what REST shows an admin session")
}

func TestListNotes_InvalidArgumentsNeverReachTheService(t *testing.T) {
	for name, args := range map[string]map[string]any{
		"claims other than all":      {"claims": "proposed"},
		"claims with relation":       {"claims": "all", "relation": "runbook"},
		"limit without claims":       {"limit": 5},
		"cursor without claims":      {"cursor": "x"},
		"subject_kind of wrong type": {"subject_kind": 1},
		"limit of wrong type":        {"claims": "all", "limit": "five"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeNotes()
			requireRPCError(t, callTool(t, viewerCtx(), notesHandler(f), "list_notes", args), codeInvalidParams)
			require.Empty(t, *f.called)
		})
	}
}

// A call that names no form is refused with a message naming the arguments
// each form needs, never the service's terse "invalid subject kind".
func TestListNotes_MissingFormNamesTheRequiredArguments(t *testing.T) {
	for name, args := range map[string]map[string]any{
		"no arguments":       nil,
		"empty arguments":    {},
		"subject_kind alone": {"subject_kind": "asset"},
		"subject_id alone":   {"subject_id": "a1"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeNotes()
			resp := callTool(t, viewerCtx(), notesHandler(f), "list_notes", args)
			requireRPCError(t, resp, codeInvalidParams)
			for _, arg := range []string{"subject_kind", "subject_id", "relation", "claims=all"} {
				require.Contains(t, resp.Error.Message, arg)
			}
			require.Empty(t, *f.called, "the service is not asked")
		})
	}
}

// An empty argument is refused before the tool runs (checkArgs), naming it.
func TestListNotes_EmptyArgumentIsRefused(t *testing.T) {
	for name, args := range map[string]map[string]any{
		"subject_kind": {"subject_kind": "", "subject_id": "a1"},
		"subject_id":   {"subject_kind": "finding", "subject_id": ""},
		"relation":     {"relation": ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeNotes()
			resp := callTool(t, viewerCtx(), notesHandler(f), "list_notes", args)
			requireRPCError(t, resp, codeInvalidParams)
			require.Contains(t, resp.Error.Message, name+" is empty")
			require.Empty(t, *f.called, "the service is not asked")
		})
	}
}

func TestListNotes_ServiceRefusalsOfTheArgumentsAreInvalidParams(t *testing.T) {
	for _, bad := range []error{note.ErrInvalidRelation, note.ErrInvalidSubjectKind, note.ErrMissingSubjectID, note.ErrInvalidLimit, note.ErrInvalidCursor} {
		f := newFakeNotes()
		f.err = bad
		requireRPCError(t, callTool(t, viewerCtx(), notesHandler(f), "list_notes", map[string]any{"claims": "all"}), codeInvalidParams)
	}
}

func TestListNotes_FailureIsAnErrorNotAnEmptyList(t *testing.T) {
	f := newFakeNotes()
	f.err = errors.New("pg down")
	requireToolError(t, callTool(t, viewerCtx(), notesHandler(f), "list_notes", map[string]any{"subject_kind": "asset", "subject_id": "a1"}))
}

// ── list_note_suggestions ────────────────────────────────────────────────────

func TestListNoteSuggestions_MatchesRESTAndPagesLikeIt(t *testing.T) {
	f := newFakeNotes()
	f.page = note.SuggestionPage{Items: []note.Suggestion{sampleSuggestion()}, Next: "111", Unread: []string{"222"}}
	h := notesHandler(f)

	got := fencedBody(t, callTool(t, adminCtx(), h, "list_note_suggestions", map[string]any{"limit": 5, "cursor": "000"}))
	require.Equal(t, asMap(t, note.NewSuggestionsResponse(f.page)), got)
	require.Equal(t, []any{"000", 5}, *f.gotArgs)
	require.Equal(t, "9 of 10 resources", got["suggestions"].([]any)[0].(map[string]any)["coverage"])
	require.Equal(t, []any{"222"}, got["unread_accounts"], "accounts that could not be read are named, not silently dropped")
	require.Equal(t, false, got["suggestions_known"])

	callTool(t, adminCtx(), h, "list_note_suggestions", nil)
	require.Equal(t, []any{"", note.DefaultSuggestionAccounts}, *f.gotArgs)
}

func TestListNoteSuggestions_AdminOnlyAndRefusedWhenScoped(t *testing.T) {
	f := newFakeNotes()
	h := notesHandler(f)
	for name, ctx := range map[string]context.Context{"viewer": viewerCtx(), "analyst": analystCtx(), "anonymous": context.Background()} {
		resp := callTool(t, ctx, h, "list_note_suggestions", nil)
		require.NotNil(t, resp.Error, name)
		require.Equal(t, codeForbidden, resp.Error.Code, name)
	}
	require.Empty(t, *f.called, "a refused caller must not reach the service")
	requireRefusedWhenScoped(t, h, scopedAdmin(), "list_note_suggestions", nil)
}

func TestListNoteSuggestions_InvalidArgumentsAndFailure(t *testing.T) {
	f := newFakeNotes()
	h := notesHandler(f)
	requireRPCError(t, callTool(t, adminCtx(), h, "list_note_suggestions", map[string]any{"limit": "ten"}), codeInvalidParams)
	requireRPCError(t, callTool(t, adminCtx(), h, "list_note_suggestions", map[string]any{"cursor": 4}), codeInvalidParams)
	require.Empty(t, *f.called)

	for _, bad := range []error{note.ErrInvalidLimit, note.ErrInvalidCursor} {
		f.err = bad
		requireRPCError(t, callTool(t, adminCtx(), notesHandler(f), "list_note_suggestions", nil), codeInvalidParams)
	}
	for _, down := range []error{note.ErrSuggestionsUnavailable, errors.New("clickhouse down")} {
		f.err = down
		requireToolError(t, callTool(t, adminCtx(), notesHandler(f), "list_note_suggestions", nil))
	}
}

// ── get_note_gaps ────────────────────────────────────────────────────────────

func TestGetNoteGaps_MatchesRESTAndStatesWhenSuggestionsWereUnread(t *testing.T) {
	f := newFakeNotes()
	s := sampleSuggestion()
	f.gaps = note.GapListing{
		Gaps:             []note.GapView{{GapRow: note.GapRow{SubjectKind: "asset", SubjectID: "a1", Account: "111", Lookups: 6, Credentials: 3}, Suggestion: &s}},
		SuggestionsKnown: false,
	}
	h := notesHandler(f)

	got := fencedBody(t, callTool(t, adminCtx(), h, "get_note_gaps", nil))
	require.Equal(t, asMap(t, note.NewGapsResponse(f.gaps)), got)
	require.Equal(t, false, got["suggestions_known"])
}

func TestGetNoteGaps_AdminSessionOnly(t *testing.T) {
	f := newFakeNotes()
	h := notesHandler(f)
	asKey := auth.ContextWithAPIKey(adminCtx(), auth.APIKeyRecord{ID: "k1", UserID: "u1", Scope: "read"})
	for name, ctx := range map[string]context.Context{"viewer": viewerCtx(), "analyst": analystCtx(), "anonymous": context.Background(), "admin api key": asKey} {
		resp := callTool(t, ctx, h, "get_note_gaps", nil)
		require.NotNil(t, resp.Error, name)
		require.Equal(t, codeForbidden, resp.Error.Code, name)
	}
	keyed := callTool(t, asKey, h, "get_note_gaps", nil)
	require.Contains(t, keyed.Error.Message, "signed-in session", "an admin API key is told why, not that it lacks the admin role")
	require.Empty(t, *f.called, "a refused caller must not reach the service")
	requireRefusedWhenScoped(t, h, scopedAdmin(), "get_note_gaps", nil)
}

func TestGetNoteGaps_FailureIsAnErrorNotAnEmptyList(t *testing.T) {
	for _, down := range []error{note.ErrGapsUnavailable, errors.New("pg down")} {
		f := newFakeNotes()
		f.err = down
		requireToolError(t, callTool(t, adminCtx(), notesHandler(f), "get_note_gaps", nil))
	}
}

func TestListNotes_RefusedToAccountLimitedCallers(t *testing.T) {
	h := notesHandler(newFakeNotes())
	requireRefusedWhenScoped(t, h, scopedViewer(), "list_notes", map[string]any{"claims": "all"})
}
