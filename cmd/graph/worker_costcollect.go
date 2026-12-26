package main

import (
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/costdata"
	awscollect "github.com/vulngraph/vulngraph/internal/collect/aws"
	"github.com/vulngraph/vulngraph/internal/jobs"
	"github.com/vulngraph/vulngraph/pkg/egress"
)

// costCollectDisabledEnv switches AWS cost collection off. Every Cost Explorer
// request is billed by AWS ($0.01 each), so an operator must be able to stop it
// without removing the connector. OFFLINE_MODE turns it off too.
const costCollectDisabledEnv = "COST_COLLECT_DISABLED"

// costCollectEnabled reports whether cost collection should run at all. An
// unrecognised switch value is an error (and reads as disabled).
func costCollectEnabled(getenv func(string) string) (bool, error) {
	off, err := egress.Disabled(getenv, costCollectDisabledEnv)
	if err != nil {
		return false, fmt.Errorf("costCollectEnabled: %w", err)
	}
	return !off, nil
}

// costCollectDeps wires the worker's cost collection. Switched off, the job
// still runs to record that collection is off, so serve can say so. It runs in
// the worker because the worker task identity is the one each connector's
// read-only role trusts. After each run the security spend rules record
// their anomalies as findings.
func costCollectDeps(getenv func(string) string, pool *pgxpool.Pool, connectors *connector.Service, findings jobs.CostSecurityFindings) (*jobs.CostCollectDeps, error) {
	on, err := costCollectEnabled(getenv)
	if err != nil {
		return nil, fmt.Errorf("costCollectDeps: %w", err)
	}
	th, err := costSecurityThresholds(getenv)
	if err != nil {
		return nil, fmt.Errorf("costCollectDeps: %w", err)
	}
	repo := costdata.NewPGRepo(pool)
	costs := costdata.NewService(repo).WithSecurityUsage(repo, th)
	return &jobs.CostCollectDeps{
		Enabled:    on,
		Connectors: connectors,
		Costs:      costs,
		AWSConfig:  awscollect.BaseConfig,
		Security:   costs,
		Findings:   findings,
	}, nil
}
