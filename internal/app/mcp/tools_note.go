package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/note"
)

// mcpNoteMaxDays is note.AgentMaxExpiry in days: the caller is usually an LLM
// agent acting on an admin's token, so what it records is looked at by a person
// or gone within a month.
const mcpNoteMaxDays = int(note.AgentMaxExpiry / (24 * time.Hour))

// NoteWriter stores a note. note.Service implements it.
type NoteWriter interface {
	Add(ctx context.Context, in note.NewNote) (note.Note, error)
}

// noteInputErrors are the add failures the caller can fix by changing its
// arguments; anything else is an internal failure.
var noteInputErrors = []error{
	note.ErrInvalidSubjectKind, note.ErrMissingSubjectID, note.ErrSubjectIDTooLong, note.ErrInvalidText, note.ErrEmptyBody, note.ErrBodyTooLong,
	note.ErrMissingExpiry, note.ErrExpiryInPast, note.ErrExpiryTooFar, note.ErrAgentExpiryTooFar, note.ErrTooManyNotes,
	note.ErrTooManyAgentNotes,
}

// WithNotes registers the add_note write tool. Admin-only — the MCP endpoint
// authenticates but does not gate on role, so the tool enforces it from the
// session. Whatever it stores is a proposed note: context only, shown as
// unconfirmed until a person confirms it.
func (h *Handler) WithNotes(w NoteWriter) *Handler {
	h.register(tool{
		Name:        "add_note",
		Annotations: annWrite,
		Description: fmt.Sprintf("Record a short note about an asset or a finding, for people and assistants who look at it later "+
			"(for example why something is the way it is). The note is context only: it never changes a score, a decision or whether "+
			"a finding is suppressed, and it is shown as unconfirmed until a person confirms it. It expires after expires_in_days "+
			"(1-%d). At most %d unexpired notes per asset or finding. Admin only.", mcpNoteMaxDays, note.MaxActivePerSubject),
		InputSchema: objSchema(map[string]any{
			"subject_kind":    strProp("what the note is about: asset or finding"),
			"subject_id":      strProp("the asset id or finding id"),
			"body":            strProp(fmt.Sprintf("the note text, 1-%d characters", note.MaxBodyRunes)),
			"expires_in_days": intProp(fmt.Sprintf("days until the note expires (1-%d)", mcpNoteMaxDays)),
		}, "subject_kind", "subject_id", "body", "expires_in_days"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			user, ok := auth.UserFromContext(ctx)
			if !ok || user.Role != auth.RoleAdmin {
				return nil, errForbidden
			}
			kind, _ := args["subject_kind"].(string)
			subject, _ := args["subject_id"].(string)
			body, _ := args["body"].(string)
			// Required like the HTTP API's expires_at: a note nobody chose an
			// end for is one nobody looks at again.
			days := intArg(args, "expires_in_days", 0)
			if days < 1 || days > mcpNoteMaxDays {
				return nil, fmt.Errorf("%w: expires_in_days must be between 1 and %d", errInvalidParams, mcpNoteMaxDays)
			}
			by := user.Email
			if by == "" {
				by = user.ID
			}
			saved, err := w.Add(ctx, note.NewNote{
				SubjectKind: strings.TrimSpace(kind), SubjectID: subject, Body: body,
				Author: "mcp:" + by, ExpiresAt: time.Now().Add(time.Duration(days) * 24 * time.Hour), Agent: true,
			})
			for _, input := range noteInputErrors {
				if errors.Is(err, input) {
					return nil, fmt.Errorf("%w: %s", errInvalidParams, strings.TrimPrefix(input.Error(), "note: "))
				}
			}
			if err != nil {
				return nil, fmt.Errorf("add_note: %w", err)
			}
			return note.Views([]note.Note{saved})[0], nil
		},
	})
	return h
}
