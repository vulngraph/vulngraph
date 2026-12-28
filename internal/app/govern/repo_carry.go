package govern

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// CarryFrom copies a re-keyed finding's standing verdict to the finding that supersedes
// it (internal/app/supersede). The copy keeps its fingerprint, which still binds (finding.Predecessor). It is idempotent: a row the
// new finding already has is kept, and a second run copies nothing. Returns
// how many rows it copied.
func (r *PGRepo) CarryFrom(ctx context.Context, oldID, newID string) (int64, error) {
	n, err := r.q.CarryDecisionVerdictFrom(ctx, sqlcgen.CarryDecisionVerdictFromParams{OldID: oldID, NewID: newID})
	if err != nil {
		return 0, fmt.Errorf("CarryFrom: %w", err)
	}
	return n, nil
}
