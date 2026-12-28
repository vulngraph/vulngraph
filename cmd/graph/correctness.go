package main

import (
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/belief"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/correctness"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/findingctx"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/httpsrv"
)

// Correctness reports and truth cases (ADR 114). Serve answers the tools and
// routes; the worker runs the scheduled re-check. Both read the probes from
// the same services the finding and asset pages answer from.

// correctnessReportsPerMinute and correctnessRechecksPerMinute are the
// per-user budgets of filing a report and of re-checking now.
const (
	correctnessReportsPerMinute  = 6
	correctnessReportsBurst      = 10
	correctnessRechecksPerMinute = 2
	correctnessRechecksBurst     = 4
)

// probeFindingContext is the finding page's read, built as serve builds it but
// with no requeuer: a probe reads, and never queues a fresh decision for a
// stale plan.
func probeFindingContext(findings *finding.Service, read *respond.Service, reasons *reasoncache.Service, signals *enrich.SignalCHRepo,
	assets *asset.Service, suppressions *suppress.Service, notes *note.Service) *findingctx.Service {
	return findingctx.NewService(findings, read, reasons, signals).
		WithSuppressions(suppressions).WithNotes(notes).WithCodeLinks(assets, findings).WithInstalls(assets).WithInventory(assets)
}

// correctnessService builds the correctness service over one process's read
// services.
func correctnessService(pool *pgxpool.Pool, findingCtx *findingctx.Service, assets *asset.Service, beliefs *belief.Service,
	connectors *connector.Service) *correctness.Service {
	return correctness.NewService(correctness.NewPGRepo(pool), correctness.Sources{
		Findings: findingCtx, Assets: assets, Beliefs: beliefs, Connectors: connectors,
	})
}

// workerTruths is the scheduled re-check's correctness service: the finding
// read built as serve builds it (the same ClickHouse blast walk, risk and
// EPSS), over the worker's own services.
func workerTruths(pool *pgxpool.Pool, ch *db.CH, assets *asset.Service, findings *finding.Service, signals *enrich.SignalCHRepo,
	reasons *reasoncache.Service, suppressions *suppress.Service, notes *note.Service, connectors *connector.Service, epss respond.EPSSScorer,
	ownerKeys []string) *correctness.Service {
	read := newFindingReadService(workloadAwareBlast{BlastRadiusProvider: assets, workloads: newWorkloadBlast(assets)}, findings, assets, signals, epss, ownerKeys).
		WithRisk(httpsrv.AssetRiskProvider(findings))
	return correctnessService(pool, probeFindingContext(findings, read, reasons, signals, assets, suppressions, notes), assets, belief.NewService(belief.NewCHRepo(ch)), connectors)
}
