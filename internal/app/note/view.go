package note

import "time"

// View is a note as an assistant or a person reads it beside the subject it is
// attached to: the same fields wherever notes are surfaced.
type View struct {
	ID         string    `json:"id"`
	Body       string    `json:"body"`
	Author     string    `json:"author"`
	AuthorKind string    `json:"author_kind"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Views converts notes to their surfaced shape. It returns a non-nil slice so a
// subject with no notes encodes as [].
func Views(notes []Note) []View {
	out := make([]View, len(notes))
	for i, n := range notes {
		out[i] = View{
			ID: n.ID, Body: n.Body, Author: n.Author, AuthorKind: n.AuthorKind,
			Status: n.Status, CreatedAt: n.CreatedAt, ExpiresAt: n.ExpiresAt,
		}
	}
	return out
}
