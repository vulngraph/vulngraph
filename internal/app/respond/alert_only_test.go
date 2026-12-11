package respond

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// ADR 103: nothing is proposed, parked or remediated from an alert-only
// runtime sensor finding.
func TestDecide_RefusesAlertOnly(t *testing.T) {
	_, err := (&Service{}).Decide(context.Background(), finding.Finding{ID: finding.AlertOnlyIDPrefix + "f1", Source: finding.AlertOnlySource})
	require.ErrorIs(t, err, ErrAlertOnly)
}
