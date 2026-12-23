package enrich

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A public repository is source disclosure, not exposure: it is not exposure
// evidence for the resource, it does not exempt the finding from age decay,
// and it is the public-repository signal instead.
func TestPublicRepositoryIsNotExposure(t *testing.T) {
	public := finding.Finding{ID: "pub", Source: "cspm", Type: "exposure", CheckID: "github-public-repo",
		ResourceID: "org/r", Severity: finding.SeverityMedium}
	require.False(t, isExposure(public))
	require.False(t, ConfirmsResourceExposure(public, "org/r"))
	require.True(t, ConfirmsPublicRepository(public, "org/r"))
	require.False(t, ConfirmsPublicRepository(public, "org/other"))

	now := time.Now()
	public.FirstDetectedAt = now.Add(-400 * 24 * time.Hour)
	factor, hit, err := FindingAge{Now: func() time.Time { return now }}.Evaluate(context.Background(), public)
	require.NoError(t, err)
	require.True(t, hit, "a year-old public-repo finding decays like any other non-exposure finding")
	require.Negative(t, factor.Points)
}
