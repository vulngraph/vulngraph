package enrich

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// ADR 103: an alert-only runtime sensor finding is never scored, so it never
// gets a band, a must-fix class or an asset risk contribution.
func TestEnrich_RefusesAlertOnly(t *testing.T) {
	for _, f := range []finding.Finding{
		{ID: "f1", Source: finding.AlertOnlySource, Severity: finding.SeverityCritical},
		{ID: finding.AlertOnlyIDPrefix + "x", Source: "cspm"},
	} {
		_, err := (&Service{}).Enrich(context.Background(), f)
		require.ErrorIs(t, err, ErrAlertOnly)
	}
}
