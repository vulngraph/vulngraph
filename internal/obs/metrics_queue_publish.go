package obs

import (
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
)

// The queue-metrics publisher's Prometheus side (internal/queuemetrics). The
// publisher reads once a minute; these export its latest reading, so
// Prometheus and CloudWatch see the same values. Split into its own file for
// metrics.go's 800-line ceiling.

// EnrichPendingStat is the enrichment pending backlog at one publisher read.
type EnrichPendingStat struct {
	Rows          int64
	OldestSeconds float64
	// Shards holds only shards with pending rows.
	Shards []EnrichPendingShardStat
}

// EnrichPendingShardStat is one shard of EnrichPendingStat.
type EnrichPendingShardStat struct {
	Shard         int
	Rows          int64
	OldestSeconds float64
}

var (
	descEnrichPendingRows = prometheus.NewDesc(namespace+"_enrich_pending_rows",
		"Findings waiting in enrichment_pending for batch scoring, at the queue-metrics publisher's last read. Absent when that read failed or is stale: unknown, never an empty queue.", nil, nil)
	descEnrichPendingOldest = prometheus.NewDesc(namespace+"_enrich_pending_oldest_seconds",
		"Seconds the oldest pending enrichment has waited since its first admission (a re-admission keeps it), at the publisher's last read. 0 with no pending rows; absent when the read failed or is stale.", nil, nil)
	descEnrichPendingShardRows = prometheus.NewDesc(namespace+"_enrich_pending_shard_rows",
		"Pending enrichment rows per shard (shard label), for shards holding work at the publisher's last read.", []string{"shard"}, nil)
	descEnrichPendingShardOldest = prometheus.NewDesc(namespace+"_enrich_pending_shard_oldest_seconds",
		"Seconds the oldest pending enrichment in a shard (shard label) has waited since its first admission. A shard far older than the rest is stuck.", []string{"shard"}, nil)
)

type queuePublishMetrics struct {
	failures *prometheus.CounterVec
}

func newQueuePublishMetrics() queuePublishMetrics {
	return queuePublishMetrics{
		failures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Subsystem: "metrics", Name: "publish_failures_total",
			Help: "Queue-metrics publisher rounds that published nothing for a source (river_queues, enrich_pending: the read failed; cloudwatch: PutMetricData failed). The series stays absent rather than reading as an empty queue, so an autoscaler holds its task count.",
		}, []string{"source"}),
	}
}

func (q queuePublishMetrics) collectors() []prometheus.Collector {
	return []prometheus.Collector{q.failures}
}

// ObserveMetricsPublishFailure counts one publisher round that published
// nothing for source.
func (m *Metrics) ObserveMetricsPublishFailure(source string) {
	if m == nil {
		return
	}
	m.queuePublish.failures.WithLabelValues(source).Inc()
}

// RegisterEnrichPending exports the publisher's latest pending reading. read
// returns false when there is no trustworthy reading (the last read failed or
// is stale), and then nothing is emitted.
func (m *Metrics) RegisterEnrichPending(read func() (EnrichPendingStat, bool)) {
	m.reg.MustRegister(&enrichPendingCollector{read: read})
}

type enrichPendingCollector struct {
	read func() (EnrichPendingStat, bool)
}

func (c *enrichPendingCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descEnrichPendingRows
	ch <- descEnrichPendingOldest
	ch <- descEnrichPendingShardRows
	ch <- descEnrichPendingShardOldest
}

func (c *enrichPendingCollector) Collect(ch chan<- prometheus.Metric) {
	s, ok := c.read()
	if !ok {
		return
	}
	ch <- prometheus.MustNewConstMetric(descEnrichPendingRows, prometheus.GaugeValue, float64(s.Rows))
	ch <- prometheus.MustNewConstMetric(descEnrichPendingOldest, prometheus.GaugeValue, s.OldestSeconds)
	for _, shard := range s.Shards {
		label := strconv.Itoa(shard.Shard)
		ch <- prometheus.MustNewConstMetric(descEnrichPendingShardRows, prometheus.GaugeValue, float64(shard.Rows), label)
		ch <- prometheus.MustNewConstMetric(descEnrichPendingShardOldest, prometheus.GaugeValue, shard.OldestSeconds, label)
	}
}
