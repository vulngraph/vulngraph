package main

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// syncedConnectors lists the connectors. connector.Service implements it.
type syncedConnectors interface {
	List(ctx context.Context, enabledOnly bool) ([]connector.Connector, error)
}

// connectorScoreMarker is asset.ScoreWriteMarker over the connectors: the
// latest sync attempt of any of them, the last time a sync may have rewritten
// the assets' own scores (CIEM writes them inside the AWS sync, success or
// not).
type connectorScoreMarker struct{ connectors syncedConnectors }

func (m connectorScoreMarker) ScoresWrittenAt(ctx context.Context) (time.Time, error) {
	cs, err := m.connectors.List(ctx, false)
	if err != nil {
		return time.Time{}, fmt.Errorf("ScoresWrittenAt: %w", err)
	}
	var latest time.Time
	for _, c := range cs {
		if c.LastSyncedAt != nil && c.LastSyncedAt.After(latest) {
			latest = *c.LastSyncedAt
		}
	}
	return latest, nil
}
