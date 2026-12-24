package enrich

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// An unwalkable seed is structural: the blast factor adds nothing and says
// "unmeasured" (never "0 reachable assets"), without the source error that
// would re-enrich it every unmeasuredRetryAfter. Neither engine falls back to
// the other, since both walk the same types.
func TestBlastRadius_UnwalkableSeedIsUnmeasuredFactor(t *testing.T) {
	unwalkable := fmt.Errorf("BlastRadiusCount: %w", asset.BlastUnwalkable("package", ""))
	cases := []struct {
		name string
		src  BlastRadius
	}{
		{"engine count", BlastRadius{Sweep: coveredSweep{}, Counter: fakeCounter{err: unwalkable}, Provider: &countingBlast{count: 5}}},
		{"clickhouse walk", BlastRadius{Provider: fakeBlast{err: unwalkable}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := finding.Finding{ID: "f", ResourceID: "pkg:npm/brotli@1.0.0", ResourceType: "package"}
			factor, applied, err := c.src.Evaluate(context.Background(), f)
			require.NoError(t, err)
			require.True(t, applied)
			assert.Zero(t, factor.Points)
			assert.Contains(t, factor.Detail, "unmeasured")
			assert.Contains(t, factor.Detail, "a package has no blast radius of its own")
			assert.NotContains(t, factor.Detail, "0 reachable")

			_, err = c.src.BlastRadiusCount(context.Background(), f.ResourceID, 2)
			require.ErrorIs(t, err, asset.ErrBlastUnwalkable, "must-fix reads it as unmeasured")
			if p, ok := c.src.Provider.(*countingBlast); ok {
				assert.Zero(t, p.calls.Load(), "an unwalkable engine answer is not retried on ClickHouse")
			}
		})
	}
}
