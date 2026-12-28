package note

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// CarryFrom copies a re-keyed finding's unexpired notes and claims to the finding that supersedes
// it (internal/app/supersede). The copy get ids derived from the note and the new finding. It is idempotent: a row the
// new finding already has is kept, and a second run copies nothing. Returns
// how many rows it copied.
func (r *PGRepo) CarryFrom(ctx context.Context, oldID, newID string) (int64, error) {
	n, err := r.q.CarryFindingNotesFrom(ctx, sqlcgen.CarryFindingNotesFromParams{OldID: oldID, NewID: newID})
	if err != nil {
		return 0, fmt.Errorf("CarryFrom: %w", err)
	}
	return n, nil
}
