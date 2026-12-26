package main

import (
	"context"
	"fmt"
	"slices"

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
	if slices.Contains(lanes.Queues(), "graph") && !lanes.Electable() {
		// A correlate requests a graph rebuild only where it holds the graph in
		// process, so a graph lane split from control is rebuilt only at boot.
		log.FromContext(ctx).Warn().Str("graph_lanes", lanes.Setting()).
			Msg("worker: the graph lane runs without control; the graph is rebuilt only at boot until it runs as control,engine")
	}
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

// startControlWork runs the boot-time work that belongs to the control lanes,
// on a process that holds them; any other process first waits for a River
// leader, and refuses to start if none appears.
func startControlWork(ctx context.Context, client *river.Client[pgx.Tx], pool *pgxpool.Pool, fullPass jobs.FullPassChecker, lanes jobs.Lanes) error {
	if !lanes.Electable() {
		if err := jobs.WaitForRiverLeader(ctx, pool, lanes); err != nil {
			return fmt.Errorf("startControlWork: %w", err)
		}
		return nil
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
	return nil
}
