package enrichwork

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A page starts only with pageReserve left before the job's deadline, so the
// processor keeps its scoring reserve; a ctx without a deadline always fits.
func TestPageFitsKeepsTheScoringReserve(t *testing.T) {
	now := time.Now()
	w := &Worker{now: func() time.Time { return now }}
	require.True(t, w.pageFits(t.Context()))
	for _, tc := range []struct {
		left time.Duration
		fits bool
	}{
		{5 * time.Minute, true},
		{pageReserve, true},
		{pageReserve - time.Second, false},
		{0, false},
	} {
		ctx, cancel := context.WithDeadline(t.Context(), now.Add(tc.left))
		require.Equal(t, tc.fits, w.pageFits(ctx), "left %s", tc.left)
		cancel()
	}
}
