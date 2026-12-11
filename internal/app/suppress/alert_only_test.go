package suppress

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// ADR 103: an alert-only runtime sensor finding is outside the pipeline a
// suppression silences; its rule is marked expected on the workload instead.
func TestSuppress_RefusesAlertOnly(t *testing.T) {
	s := &Service{now: time.Now}
	id := finding.AlertOnlyIDPrefix + "f1"
	exp := time.Now().Add(24 * time.Hour)
	_, err := s.SuppressUntil(context.Background(), id, "noise", "alice", exp)
	require.ErrorIs(t, err, ErrAlertOnly)
	_, err = s.Review(context.Background(), id, "alice", exp)
	require.ErrorIs(t, err, ErrAlertOnly)
	n, err := s.SuppressMany(context.Background(), []string{"0123", id}, "noise", "alice", exp)
	require.ErrorIs(t, err, ErrAlertOnly)
	require.Zero(t, n, "the batch is refused whole")
	carried, err := s.CarryForward(context.Background(), id, "0123")
	require.NoError(t, err)
	require.False(t, carried)
}
