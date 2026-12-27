// Package queuemetrics publishes the job-queue autoscaling signal: per River
// lane, the oldest available job's age and the available and running depth,
// and the enrichment pending backlog's oldest admission age and depth.
//
// It reads once per interval and sends the reading to Prometheus (the
// pending backlog; the River lanes already have scrape-time gauges in obs)
// and, when configured, to CloudWatch custom metrics. A source whose read
// failed publishes nothing for that round: CloudWatch sees missing data and
// a scaling alarm with TreatMissingData = missing holds the task count,
// where a published 0 would read as an empty queue and scale in.
//
// Exactly one process may run it, or each datapoint is sent twice.
package queuemetrics

import (
	"context"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"

	"github.com/vulngraph/vulngraph/internal/jobs"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// CloudWatch metric names. Units are Seconds for ages and Count for depths.
const (
	MetricQueueOldestAvailable = "QueueOldestAvailableSeconds"
	MetricQueueAvailable       = "QueueAvailable"
	MetricQueueRunning         = "QueueRunning"
	MetricEnrichPendingRows    = "EnrichPendingRows"
	MetricEnrichOldestPending  = "EnrichOldestPendingSeconds"
	// The re-score wave's pending rows (the reenrich_bulk lane), apart from
	// the enrich lane's, which is what the enrich pool drains.
	MetricRescorePendingRows   = "ReenrichBulkPendingRows"
	MetricRescoreOldestPending = "ReenrichBulkOldestPendingSeconds"
	// DimensionQueue names the River queue on the Queue* metrics.
	DimensionQueue = "Queue"
)

// Sources of graph_metrics_publish_failures_total.
const (
	SourceRiverQueues   = "river_queues"
	SourceEnrichPending = "enrich_pending"
	SourceCloudWatch    = "cloudwatch"
)

const (
	defaultInterval = time.Minute
	readTimeout     = 10 * time.Second
	putTimeout      = 15 * time.Second
	// maxDatumsPerPut is PutMetricData's per-request metric limit.
	maxDatumsPerPut = 1000
	// staleAfter intervals without a good pending read, Prometheus stops
	// exporting the last one: a stopped publisher is unknown, not steady.
	staleAfter = 3
)

// CloudWatchAPI is the PutMetricData call of *cloudwatch.Client.
type CloudWatchAPI interface {
	PutMetricData(ctx context.Context, in *cloudwatch.PutMetricDataInput, optFns ...func(*cloudwatch.Options)) (*cloudwatch.PutMetricDataOutput, error)
}

// Config wires a Publisher.
type Config struct {
	Lanes   func(context.Context) ([]jobs.LaneStat, error)
	Pending func(context.Context) (enrichwork.LaneBacklogs, error)
	Metrics *obs.Metrics
	// CloudWatch is nil unless a namespace is configured; nil sends nothing
	// to AWS.
	CloudWatch CloudWatchAPI
	Namespace  string
	// Interval defaults to one minute.
	Interval time.Duration
	// Now defaults to time.Now.
	Now func() time.Time
}

// Publisher is the periodic reader and sender. Its pending reading is
// exported through obs.Metrics.RegisterEnrichPending (LatestPending).
type Publisher struct {
	cfg Config

	mu        sync.Mutex
	pending   obs.EnrichPendingStat
	pendingAt time.Time
}

// New builds a Publisher and registers its pending reading with cfg.Metrics.
func New(cfg Config) *Publisher {
	if cfg.Interval <= 0 {
		cfg.Interval = defaultInterval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	p := &Publisher{cfg: cfg}
	if cfg.Metrics != nil {
		cfg.Metrics.RegisterEnrichPending(p.LatestPending)
	}
	return p
}

// Run publishes now and then once per interval until ctx ends.
func (p *Publisher) Run(ctx context.Context) {
	ticker := time.NewTicker(p.cfg.Interval)
	defer ticker.Stop()
	for {
		p.PublishOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// PublishOnce reads both sources and publishes what was read. A failed read
// publishes nothing for its source and counts a failure.
func (p *Publisher) PublishOnce(ctx context.Context) {
	logger := log.FromContext(ctx)
	now := p.cfg.Now()
	var data []types.MetricDatum

	readCtx, cancel := context.WithTimeout(ctx, readTimeout)
	lanes, err := p.cfg.Lanes(readCtx)
	cancel()
	if ctx.Err() != nil {
		return // shutting down: neither a reading nor a failure
	}
	if err != nil {
		logger.Warn().Err(err).Msg("queue metrics: River lanes unread; nothing published for them this round")
		p.cfg.Metrics.ObserveMetricsPublishFailure(SourceRiverQueues)
	} else {
		data = append(data, laneData(lanes, now)...)
	}

	readCtx, cancel = context.WithTimeout(ctx, readTimeout)
	backlog, err := p.cfg.Pending(readCtx)
	cancel()
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		logger.Warn().Err(err).Msg("queue metrics: enrichment pending unread; nothing published for it this round")
		p.cfg.Metrics.ObserveMetricsPublishFailure(SourceEnrichPending)
		p.setPending(obs.EnrichPendingStat{}, time.Time{})
	} else {
		p.setPending(pendingStat(backlog), now)
		data = append(data, pendingData(backlog, now)...)
	}

	if p.cfg.CloudWatch == nil || len(data) == 0 {
		return
	}
	for start := 0; start < len(data); start += maxDatumsPerPut {
		end := min(start+maxDatumsPerPut, len(data))
		putCtx, cancel := context.WithTimeout(ctx, putTimeout)
		_, err := p.cfg.CloudWatch.PutMetricData(putCtx, &cloudwatch.PutMetricDataInput{
			Namespace:  aws.String(p.cfg.Namespace),
			MetricData: data[start:end],
		})
		cancel()
		if err != nil {
			logger.Warn().Err(err).Str("namespace", p.cfg.Namespace).Msg("queue metrics: PutMetricData failed")
			p.cfg.Metrics.ObserveMetricsPublishFailure(SourceCloudWatch)
			return
		}
	}
}

// LatestPending is the last good pending reading, or false when the last
// read failed or no read has succeeded within staleAfter intervals.
func (p *Publisher) LatestPending() (obs.EnrichPendingStat, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pendingAt.IsZero() || p.cfg.Now().Sub(p.pendingAt) > staleAfter*p.cfg.Interval {
		return obs.EnrichPendingStat{}, false
	}
	return p.pending, true
}

func (p *Publisher) setPending(s obs.EnrichPendingStat, at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pending, p.pendingAt = s, at
}

func pendingStat(lanes enrichwork.LaneBacklogs) obs.EnrichPendingStat {
	b := lanes.Fresh
	s := obs.EnrichPendingStat{Rows: b.Rows, OldestSeconds: b.OldestAge.Seconds(),
		RescoreRows: lanes.Rescore.Rows, RescoreOldestSeconds: lanes.Rescore.OldestAge.Seconds()}
	for _, shard := range b.Shards {
		s.Shards = append(s.Shards, obs.EnrichPendingShardStat{Shard: int(shard.Shard), Rows: shard.Rows, OldestSeconds: shard.OldestAge.Seconds()})
	}
	return s
}

func datum(name string, unit types.StandardUnit, value float64, at time.Time, dims ...types.Dimension) types.MetricDatum {
	return types.MetricDatum{
		MetricName: aws.String(name),
		Unit:       unit,
		Value:      aws.Float64(value),
		Timestamp:  aws.Time(at),
		Dimensions: dims,
	}
}

func laneData(lanes []jobs.LaneStat, at time.Time) []types.MetricDatum {
	out := make([]types.MetricDatum, 0, 3*len(lanes))
	for _, l := range lanes {
		dim := types.Dimension{Name: aws.String(DimensionQueue), Value: aws.String(l.Queue)}
		out = append(out,
			datum(MetricQueueOldestAvailable, types.StandardUnitSeconds, l.OldestAvailable.Seconds(), at, dim),
			datum(MetricQueueAvailable, types.StandardUnitCount, float64(l.Available), at, dim),
			datum(MetricQueueRunning, types.StandardUnitCount, float64(l.Running), at, dim),
		)
	}
	return out
}

// pendingData sends each lane under its own names: EnrichPending* is the
// enrich lane alone, so the enrich pool never scales on a wave it cannot drain.
func pendingData(lanes enrichwork.LaneBacklogs, at time.Time) []types.MetricDatum {
	return []types.MetricDatum{
		datum(MetricEnrichPendingRows, types.StandardUnitCount, float64(lanes.Fresh.Rows), at),
		datum(MetricEnrichOldestPending, types.StandardUnitSeconds, lanes.Fresh.OldestAge.Seconds(), at),
		datum(MetricRescorePendingRows, types.StandardUnitCount, float64(lanes.Rescore.Rows), at),
		datum(MetricRescoreOldestPending, types.StandardUnitSeconds, lanes.Rescore.OldestAge.Seconds(), at),
	}
}
