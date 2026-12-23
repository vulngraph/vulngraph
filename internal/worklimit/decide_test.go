package worklimit

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Decide counts against its own slot limit: enrichment-class work filling
// every enrichment slot does not keep a decision waiting.
func TestDecideHasItsOwnSlots(t *testing.T) {
	c, _ := ampleController(t)
	c.status.EnrichConcurrency = 1
	defer admit(t, c, Enrich, queued(t, c, Enrich))()
	d := refuse(t, c, Enrich, queued(t, c, Enrich))
	require.Contains(t, d.reason, "adaptive concurrency limit")
	defer admit(t, c, Decide, queued(t, c, Decide))()
	d = refuse(t, c, Decide, queued(t, c, Decide))
	require.Contains(t, d.reason, "adaptive concurrency limit", "decide keeps a slot limit of its own")
}

// Beside a running heavy phase, headroom too small for a light allowance still
// fits a decision's smaller one.
func TestDecideRunsBesideHeavyPhaseWhereLightAllowanceDoesNot(t *testing.T) {
	c, sample := ampleController(t)
	pause := sample.MemoryLimit * pausePercent / 100
	defer admit(t, c, Graph, queued(t, c, Graph))()
	setUsed(c, sample, pause-32*mib)
	d := refuse(t, c, Enrich, queued(t, c, Enrich))
	require.Contains(t, d.reason, "reserved for the running heavy phase")
	defer admit(t, c, Decide, queued(t, c, Decide))()
	require.Equal(t, decideAllowance, c.lightPending, "a decision charges its own allowance")
	setUsed(c, sample, pause-8*mib)
	d = refuse(t, c, Decide, queued(t, c, Decide))
	require.Contains(t, d.reason, "reserved for the running heavy phase", "headroom below the decide allowance still refuses")
}

// Fairness: a heavy phase waiting for light work to finish so its replacement
// fits is not kept waiting by new decisions.
func TestDecideWaitsForADrainingHeavyPhase(t *testing.T) {
	c, _ := ampleController(t)
	defer admit(t, c, Graph, queued(t, c, Graph))()
	c.heavyDraining = true
	d := refuse(t, c, Decide, queued(t, c, Decide))
	require.True(t, d.waitForSlot)
	require.Contains(t, d.reason, "waiting for light work to finish")
}
