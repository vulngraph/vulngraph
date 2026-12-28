package agentwork

import (
	"encoding/base64"
	"fmt"
	"strings"
	"time"
)

// PageCursor marks where a newest-first listing resumes: the last row the
// page before read, before any scope filter dropped it.
type PageCursor struct {
	CreatedAt time.Time
	ID        string
}

// Encode returns the opaque form of the cursor.
func (c PageCursor) Encode() string {
	return base64.RawURLEncoding.EncodeToString([]byte(c.CreatedAt.UTC().Format(time.RFC3339Nano) + "|" + c.ID))
}

// DecodeCursor parses what Encode returned; "" is no cursor (nil).
func DecodeCursor(s string) (*PageCursor, error) {
	if s == "" {
		return nil, nil
	}
	bad := fmt.Errorf("%w: cursor is not one a listing returned", ErrInvalid)
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, bad
	}
	ts, id, ok := strings.Cut(string(raw), "|")
	at, perr := time.Parse(time.RFC3339Nano, ts)
	if !ok || perr != nil || !uuidRE.MatchString(id) {
		return nil, bad
	}
	return &PageCursor{CreatedAt: at, ID: id}, nil
}

// cutPage trims a read of up to limit+1 rows to limit. truncated says the
// extra row was there, so more exist, and next is the cursor after the last
// row kept ("" when nothing more exists).
func cutPage[T any](rows []T, limit int, key func(T) PageCursor) (page []T, truncated bool, next string) {
	if len(rows) <= limit {
		return rows, false, ""
	}
	page = rows[:limit]
	return page, true, key(page[limit-1]).Encode()
}

func proposalKey(p Proposal) PageCursor { return PageCursor{CreatedAt: p.CreatedAt, ID: p.ID} }
func workItemKey(w WorkItem) PageCursor { return PageCursor{CreatedAt: w.CreatedAt, ID: w.ID} }
