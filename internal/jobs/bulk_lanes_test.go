package jobs

import (
	"strings"
	"testing"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/internal/worklimit"
	"github.com/vulngraph/vulngraph/migrations"
)

// The advisory refreshes and their projections run on their own lane, which
// the sync pool consumes. On the enrich lane a logic-version re-score held the
// enrich pool's memory, the capacity controller deferred refresh_osv for hours
// and vulnerability data stopped moving. A kind moved back fails here, as does
// any bulk-class kind routed to the enrich lane.
func TestAdvisoryKindsStayOffTheEnrichLane(t *testing.T) {
	queues := queueOfKind()
	for _, args := range []river.JobArgs{
		RefreshOSVArgs{}, RefreshMalFeedArgs{}, RefreshDistroAdvisoriesArgs{},
		RefreshVMVulnArgs{}, RefreshBaseImagesArgs{},
	} {
		assert.Equal(t, queueAdvisories, queues[args.Kind()], "%s routes to the advisories lane", args.Kind())
	}
	for kind, queue := range queues {
		if class, _ := capacityClass(kind); class == worklimit.Bulk {
			assert.NotEqual(t, queueEnrich, queue, "%s is bulk-class work on the enrich lane", kind)
		}
	}
	assert.Contains(t, lanePresets["sync"], queueAdvisories, "the sync pool consumes the advisories lane")
	assert.NotContains(t, lanePresets["enrich"], queueAdvisories)
	assert.Equal(t, 1, queueWorkerCounts[queueAdvisories], "a process runs one heavy phase at a time")
}

// River fetches by queue, so rows queued before the advisory kinds moved off
// enrich stayed there (refresh_osv kept running on the enrich pool). Migration
// 00072 moves them; a kind routed to advisories that it does not name is
// stranded the same way.
func TestRequeueMigrationNamesEveryAdvisoryKind(t *testing.T) {
	raw, err := migrations.FS.ReadFile("postgres/00072_requeue_advisory_jobs.sql")
	require.NoError(t, err)
	sql := string(raw)
	for kind, queue := range queueOfKind() {
		if queue == queueAdvisories {
			assert.True(t, strings.Contains(sql, "'"+kind+"'"), "migration 00072 moves queued %s rows off enrich", kind)
		}
	}
}

// A re-score wave runs on its own lane and capacity class, and change-driven
// enrichment stays on the enrich lane: fresh work never waits behind the wave
// for a River slot or an enrich admission slot. The lane follows from the
// priority a producer admits at, so the corpus re-score lands on the wave's
// lane and the drift sweep, fresh changes and the urgent known-exploited
// re-score stay on enrich.
func TestRescoreWaveHasItsOwnLane(t *testing.T) {
	assert.Equal(t, queueEnrich, enrichwork.QueueFresh)
	assert.Equal(t, queueReenrichBulk, enrichwork.QueueRescore)
	assert.NotEqual(t, queueEnrich, queueReenrichBulk)

	queues := queueOfKind()
	assert.Equal(t, queueEnrich, queues[enrichwork.EnrichBatchArgs{}.Kind()])
	assert.Equal(t, queueReenrichBulk, queues[enrichwork.RescoreBatchArgs{}.Kind()])

	assert.GreaterOrEqual(t, reenrichPriorityFor(true), enrichwork.RescorePriority, "the corpus re-score is the wave")
	assert.Less(t, reenrichPriorityFor(false), enrichwork.RescorePriority, "the urgent re-score stays on enrich")
	assert.Less(t, enrichSweepPriority, enrichwork.RescorePriority, "the drift sweep stays on enrich")
	assert.Less(t, river.PriorityDefault, enrichwork.RescorePriority, "fresh changes stay on enrich")

	class, managed := capacityClass(enrichwork.RescoreBatchArgs{}.Kind())
	require.True(t, managed)
	assert.Equal(t, worklimit.Rescore, class, "the wave counts against its own slots, never enrich's")

	assert.NotContains(t, lanePresets["enrich"], queueReenrichBulk, "the enrich pool never runs the wave")
	assert.Equal(t, []string{queueReenrichBulk}, lanePresets[queueReenrichBulk])
	assert.Less(t, queueWorkerCounts[queueReenrichBulk], enrichWorkers)
}
