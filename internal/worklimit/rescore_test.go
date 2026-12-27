package worklimit

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A re-score wave counts against its own slots: wave batches filling theirs
// leave change-driven enrichment its slot, and the other way round.
func TestRescoreHasItsOwnSlots(t *testing.T) {
	c, _ := ampleController(t)
	c.status.EnrichConcurrency = 1
	defer admit(t, c, Rescore, queued(t, c, Rescore))()
	d := refuse(t, c, Rescore, queued(t, c, Rescore))
	require.Contains(t, d.reason, "adaptive concurrency limit")
	defer admit(t, c, Enrich, queued(t, c, Enrich))()
	d = refuse(t, c, Enrich, queued(t, c, Enrich))
	require.Contains(t, d.reason, "adaptive concurrency limit", "enrich keeps its slot beside the wave")
	require.False(t, isHeavy(Rescore), "a wave batch is light work")
}
