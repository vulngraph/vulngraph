package findingctx

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// Factor details are a snapshot from when the finding was scored, while the
// narrative and lineage are read live. The response carries the snapshot time
// so the two cannot silently contradict.
func TestContext_FactorsCarryTheirAsOfTime(t *testing.T) {
	scored := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		asOf time.Time
		want *time.Time
	}{
		{"recorded breakdown", scored, &scored},
		{"never enriched", time.Time{}, nil},
		{"ClickHouse epoch sentinel", time.Unix(0, 0).UTC(), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			find := fakeFindings{f: finding.Finding{ID: "f1"}}
			fac := fakeFactors{factors: []enrich.Factor{{Source: "supply_chain", Points: 20, Detail: "174 runtimes"}}, asOf: tc.asOf}
			fc, err := svc(find, fakeReason{}, fac).Context(context.Background(), "f1")
			require.NoError(t, err)
			require.Equal(t, tc.asOf, fc.FactorsAsOf)
			require.Equal(t, tc.want, ToResponse(fc).FactorsAsOf)
		})
	}
}
