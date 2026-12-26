package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/jobs"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/internal/queuemetrics"
)

// queueMetricsRole is the one process role that runs the queue-metrics
// publisher. Exactly one process may, or every datapoint is sent twice; serve
// runs several replicas, so it never does. Until GRAPH_LANES (scaling design
// §3) exists that process is the worker. When the control role lands, start
// the monitors from control with role "control" and set this to "control".
const queueMetricsRole = "worker"

// newCloudWatch builds the CloudWatch client from the ambient credential chain
// (the ECS task role, IRSA, the instance profile) and AWS_REGION.
func newCloudWatch(ctx context.Context) (queuemetrics.CloudWatchAPI, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("newCloudWatch: %w", err)
	}
	if cfg.Region == "" {
		return nil, fmt.Errorf("newCloudWatch: QUEUE_METRICS_CLOUDWATCH_NAMESPACE is set but AWS_REGION is not")
	}
	return cloudwatch.NewFromConfig(cfg), nil
}

// queueMetricsPublisher builds the publisher, or returns nil when nothing
// would read its values: no CloudWatch namespace and no METRICS_PORT. Only
// QUEUE_METRICS_CLOUDWATCH_NAMESPACE calls newCloud, so with it unset (Compose,
// Helm, local) nothing is sent to AWS.
func queueMetricsPublisher(
	ctx context.Context,
	getenv func(string) string,
	pool *pgxpool.Pool,
	metrics *obs.Metrics,
	newCloud func(context.Context) (queuemetrics.CloudWatchAPI, error),
) (*queuemetrics.Publisher, error) {
	namespace := strings.TrimSpace(getenv("QUEUE_METRICS_CLOUDWATCH_NAMESPACE"))
	if namespace == "" && getenv("METRICS_PORT") == "" {
		return nil, nil
	}
	cfg := queuemetrics.Config{
		Lanes:   func(ctx context.Context) ([]jobs.LaneStat, error) { return jobs.ReadLaneStats(ctx, pool) },
		Pending: enrichwork.NewRepo(pool).Backlog,
		Metrics: metrics,
	}
	if namespace != "" {
		cw, err := newCloud(ctx)
		if err != nil {
			return nil, fmt.Errorf("queueMetricsPublisher: %w", err)
		}
		cfg.CloudWatch, cfg.Namespace = cw, namespace
	}
	return queuemetrics.New(cfg), nil
}

// startQueueMonitors starts the per-minute River queue-stats log and, in the
// queueMetricsRole process, the queue-metrics publisher.
func startQueueMonitors(ctx context.Context, role string, getenv func(string) string, pool *pgxpool.Pool, metrics *obs.Metrics) error {
	safego(ctx, "river-queue-stats", func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				jobs.LogQueueStats(ctx, pool)
			}
		}
	})
	if role != queueMetricsRole {
		return nil
	}
	publisher, err := queueMetricsPublisher(ctx, getenv, pool, metrics, newCloudWatch)
	if err != nil || publisher == nil {
		return err
	}
	safego(ctx, "queue-metrics-publisher", func() { publisher.Run(ctx) })
	return nil
}
