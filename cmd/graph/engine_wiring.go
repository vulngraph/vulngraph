package main

import (
	"context"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/app/loadset"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/jobs"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// engineAdapters are the graph engine reads enrichment and respond make.
// Each field is nil when there is no engine, and the caller then reads
// ClickHouse alone.
type engineAdapters struct {
	counter      enrich.BlastRadiusCounter
	population   enrich.GraphPopulation
	respondBlast respond.BlastRadiusProvider
	deploy       enrich.EngineDeployGraph
	reach        enrich.ReachProvider
	graphCtx     jobs.GraphContextProvider
}

// newEngineAdapters wires the engine reads: in process when this worker holds
// the graph (the default), over the internal RPC when it does not and remote
// is set, or none.
func newEngineAdapters(graphDB *graphstore.Service, remote *remoteEngine, assets *asset.Service, findings *finding.Service) engineAdapters {
	switch {
	case graphDB != nil:
		return engineAdapters{
			counter:      engineBlastCounter{graph: graphDB}, // graph engine primary for scoring (single count query)
			population:   graphDB,
			respondBlast: &engineBlastProvider{graph: graphDB, assets: assets},
			deploy:       &engineDeployGraph{graph: graphDB},
			reach:        &engineGraphCtx{graph: graphDB}, // only InternetHops is used
			graphCtx:     &engineGraphCtx{graph: graphDB, assetsFallback: assets, findingsFallback: findings},
		}
	case remote != nil:
		// No population: a remote engine with no graph answers not ready, which
		// reads ClickHouse as an unavailable engine does.
		return engineAdapters{
			counter:      engineBlastCounter{graph: remote},
			respondBlast: &engineBlastProvider{remote: remote, assets: assets},
			deploy:       &engineDeployGraph{graph: remote},
			reach:        &engineGraphCtx{graph: remote},
			graphCtx: remoteGraphCtx{
				engineGraphCtx: &engineGraphCtx{graph: remote, assetsFallback: assets, findingsFallback: findings},
				remote:         remote,
			},
		}
	}
	return engineAdapters{graphCtx: &graphCtxSvc{assets: assets, findings: findings}}
}

// workerRemoteEngine is the remote graph engine client for a worker that does
// not hold the graph (GRAPH_RPC_PORT unset) and names one (GRAPH_RPC_URL),
// or nil.
func workerRemoteEngine(ctx context.Context, getenv func(string) string, graphDB *graphstore.Service, metrics *obs.Metrics) *remoteEngine {
	url := getenv("GRAPH_RPC_URL")
	if graphDB != nil || url == "" {
		return nil
	}
	log.FromContext(ctx).Info().Str("graph_rpc_url", url).
		Msg("worker: graph engine is remote — enrichment and respond read it over the internal RPC")
	return newRemoteEngine(url, getenv("GRAPH_RPC_SECRET"), metrics.ObserveRemoteGraphFallback)
}

// engineRefresher keeps this process's graph current, or is nil when the
// process holds no graph. partialEvery is GRAPH_PARTIAL_REFRESH_INTERVAL; zero
// keeps the default (jobs.DefaultPartialRefreshInterval).
func engineRefresher(graphDB *graphstore.Service, syncFn jobs.EngineSyncer, repo *graphstore.PGRefreshRequestRepo, marker *loadset.Service, partialEvery time.Duration) *jobs.EngineRefresher {
	if graphDB == nil {
		return nil
	}
	return jobs.NewEngineRefresher(syncFn, graphDB, repo, loadSetMarker{marker}, repo).WithPartialRefreshInterval(partialEvery)
}

// bootEngine loads the graph, then runs engineRefreshLoop for the life of the
// process. A snapshot (the local file, or the S3 mirror's) serves in seconds
// and the loop's first poll catches it up to ClickHouse. Without a usable one
// the build runs inline, so the readiness probe has a graph to serve, and the
// loop retries a failed build until one succeeds.
func bootEngine(ctx context.Context, graphDB *graphstore.Service, refresher *jobs.EngineRefresher, signals graphstore.SignalSource) {
	// Registered as live (covering nothing yet) before the first build, and
	// while building or failing, and deregistered on shutdown, so a tracked
	// refresh waits for exactly the replicas that serve or will serve the graph.
	safego(ctx, "graph-engine-heartbeat", func() { refresher.RunHeartbeat(ctx) })
	if err := graphDB.LoadFromSnapshot(ctx, signals); err == nil {
		log.FromContext(ctx).Info().Msg("worker: graph engine warm-started from snapshot — refreshing to current topology in background")
	} else {
		log.FromContext(ctx).Info().Err(err).Str("snapshot_source", "rebuild").Msg("worker: snapshot unavailable — loading from ClickHouse")
		if err := refresher.Refresh(ctx); err != nil {
			log.FromContext(ctx).Warn().Err(err).Msg("worker: initial graph engine sync failed — retrying in background")
		}
	}
	safego(ctx, "graph-engine-refresh-loop", func() { refresher.Run(ctx) })
}
