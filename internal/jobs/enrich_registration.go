package jobs

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

// Production and complete pipeline replays share the same batch/singleton/sweep
// registration. Legacy queued jobs hand off atomically; the batch processor uses
// the same cache, graph sources and downstream policies as the singleton worker.
func registerEnrichmentWorkers(workers *river.Workers, pool *pgxpool.Pool, worker *EnrichWorker, findings *finding.Service) {
	river.AddWorker(workers, worker)
	repo, processor := enrichwork.NewRepo(pool), &batchEnrichmentProcessor{worker: worker, findings: findings}
	river.AddWorker(workers, enrichwork.NewWorker(repo, processor))
	river.AddWorker(workers, enrichwork.NewRescoreWorker(repo, processor))
	river.AddWorker(workers, &EnrichChangesWorker{changes: findings})
	river.AddWorker(workers, newEnrichSweepWorker(findings, worker.cache, &enrichmentSweepChecker{worker: worker, findings: findings}, newDriftSweepGate(worker.graph)))
}
