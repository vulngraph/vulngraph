package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
)

type listedConnectors struct {
	cs  []connector.Connector
	err error
}

func (l listedConnectors) List(context.Context, bool) ([]connector.Connector, error) {
	return l.cs, l.err
}

// The risk tail's score marker is the latest sync attempt of any connector:
// CIEM rewrites the assets' own scores inside the AWS sync, success or not.
func TestConnectorScoreMarker(t *testing.T) {
	early, late := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC), time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	got, err := connectorScoreMarker{listedConnectors{cs: []connector.Connector{{LastSyncedAt: &early}, {}, {LastSyncedAt: &late}}}}.ScoresWrittenAt(context.Background())
	require.NoError(t, err)
	require.Equal(t, late, got)

	_, err = connectorScoreMarker{listedConnectors{err: errors.New("pg down")}}.ScoresWrittenAt(context.Background())
	require.Error(t, err, "an unread marker is an error, never a stable order")
}
