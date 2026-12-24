package connector

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// UnreachableScopes returns since when each of a connector's scopes has been
// unreachable on every sweep; a scope reached since is absent.
func (r *PGRepo) UnreachableScopes(ctx context.Context, connectorID string) (map[string]time.Time, error) {
	rows, err := r.q.ListConnectorUnreachableScopes(ctx, connectorID)
	if err != nil {
		return nil, fmt.Errorf("UnreachableScopes: %w", err)
	}
	out := make(map[string]time.Time, len(rows))
	for _, row := range rows {
		out[row.Scope] = row.Since
	}
	return out, nil
}

// RecordUnreachableScopes starts (or keeps) the unreachable run of each scope
// in unreachable, stamped at, and ends it for each scope in reached.
func (r *PGRepo) RecordUnreachableScopes(ctx context.Context, connectorID string, unreachable, reached []string, at time.Time) error {
	if len(reached) > 0 {
		if err := r.q.ClearConnectorScopesUnreachable(ctx, sqlcgen.ClearConnectorScopesUnreachableParams{
			ConnectorID: connectorID, Scopes: reached,
		}); err != nil {
			return fmt.Errorf("RecordUnreachableScopes: clear: %w", err)
		}
	}
	if len(unreachable) > 0 {
		if err := r.q.MarkConnectorScopesUnreachable(ctx, sqlcgen.MarkConnectorScopesUnreachableParams{
			ConnectorID: connectorID, Scopes: unreachable, Since: at,
		}); err != nil {
			return fmt.Errorf("RecordUnreachableScopes: mark: %w", err)
		}
	}
	return nil
}
