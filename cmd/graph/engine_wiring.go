package main

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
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
