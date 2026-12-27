package main

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/jobs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// workerLanes resolves GRAPH_LANES (unset is every lane) and logs which lanes
// this worker takes and whether it may lead River. An unknown name stops the
// worker before it touches a datastore.
func workerLanes(ctx context.Context, getenv func(string) string) (jobs.Lanes, error) {
	lanes, err := jobs.ParseLanes(getenv("GRAPH_LANES"))
	if err != nil {
		return jobs.Lanes{}, fmt.Errorf("workerLanes: %w", err)
	}
	log.FromContext(ctx).Info().Str("graph_lanes", lanes.Setting()).Strs("lanes", lanes.Queues()).
		Bool("leader_candidate", lanes.Electable()).Msg("worker: lanes")
	return lanes, nil
}

// workerRespondWorkers resolves GRAPH_RESPOND_WORKERS (unset is one) so an
// invalid value stops the worker before it touches a datastore.
func workerRespondWorkers(getenv func(string) string) (int, error) {
	n, err := jobs.ParseRespondWorkers(getenv("GRAPH_RESPOND_WORKERS"))
	if err != nil {
		return 0, fmt.Errorf("workerRespondWorkers: %w", err)
	}
	return n, nil
}

// workerReenrichRates resolves REENRICH_FINDINGS_PER_MINUTE and
// REENRICH_FINDINGS_PER_MINUTE_MAX (unset is the default) so an invalid value
// stops the worker before it touches a datastore.
func workerReenrichRates(getenv func(string) string) (floor, ceiling int, err error) {
	floor, ceiling, err = jobs.ParseReenrichRates(getenv("REENRICH_FINDINGS_PER_MINUTE"), getenv("REENRICH_FINDINGS_PER_MINUTE_MAX"))
	if err != nil {
		return 0, 0, fmt.Errorf("workerReenrichRates: %w", err)
	}
	return floor, ceiling, nil
}

// startControlWork runs the boot-time work that belongs to the control lanes,
// on a process that holds them. Any other process starts at once and watches
// for a River leader in the background, reporting itself degraded while none
// appears (jobs.WatchRiverLeader): an engine task that waited for one would
// keep the graph RPC, and its liveness route, down with the control worker.
func startControlWork(ctx context.Context, client *river.Client[pgx.Tx], pool *pgxpool.Pool, fullPass jobs.FullPassChecker,
	truths jobs.TruthRechecker, lanes jobs.Lanes) {
	if !lanes.Electable() {
		safego(ctx, "river-leader-watch", func() { jobs.WatchRiverLeader(ctx, pool, lanes) })
		return
	}
	// One boot-time full sweep (unique, so a sibling replica's or the periodic's
	// is not duplicated). A correlate left 'running' by a crashed pod is not
	// cancelled here: from this pod it is indistinguishable from a live replica's
	// sweep, and River's rescuer retries it once it outlives its Timeout.
	if err := jobs.EnqueueBootCorrelate(ctx, client); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("worker: boot correlate enqueue failed")
	}
	// If enrichment semantics changed since the corpus was last fully processed,
	// enqueue exactly one bulk pass. Without this, a bumped enrichcache.LogicVersion
	// only invalidates the change-gate — it cannot re-enqueue findings whose assets
	// never change, which is most of them.
	jobs.TriggerFullPassIfVersionChanged(ctx, pool, fullPass)
	// A binary version no truth-case re-check has run under is a deploy:
	// re-check every truth case once it has correlated (ADR 114).
	jobs.EnqueueTruthRecheckOnNewVersion(ctx, client, truths, version)
}
