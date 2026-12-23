package obs

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/vulngraph/vulngraph/internal/worklimit"
)

var (
	capacityState       = prometheus.NewDesc(namespace+"_worker_capacity_state", "Worker admission state; unknown is not unconstrained. Does not measure result freshness.", []string{"state"}, nil)
	capacityBytes       = prometheus.NewDesc(namespace+"_worker_capacity_bytes", "Observed worker container memory and requested additional native headroom.", []string{"measurement"}, nil)
	capacityConcurrency = prometheus.NewDesc(namespace+"_worker_admission_concurrency", "Current light-job admission concurrency, within the queue's fixed ceiling.", []string{"class"}, nil)
	capacityDeferred    = prometheus.NewDesc(namespace+"_worker_admission_deferred_total", "Admissions returned to the queue for a later retry. Waiting in process for a slot or a turn is not counted.", nil, nil)
)

type capacityCollector struct{ read func() worklimit.Status }

func (m *Metrics) RegisterWorkerCapacity(read func() worklimit.Status) {
	m.reg.MustRegister(&capacityCollector{read: read})
}

func (c *capacityCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- capacityState
	ch <- capacityBytes
	ch <- capacityConcurrency
	ch <- capacityDeferred
}

func (c *capacityCollector) Collect(ch chan<- prometheus.Metric) {
	s := c.read()
	for _, state := range []string{"ready", "busy", "throttled", "capacity_blocked", "unknown", "unmanaged"} {
		value := 0.
		if s.State == state {
			value = 1
		}
		ch <- prometheus.MustNewConstMetric(capacityState, prometheus.GaugeValue, value, state)
	}
	if s.State != "unknown" {
		for key, value := range map[string]int64{"limit": s.MemoryLimitBytes, "used": s.MemoryUsedBytes, "required_free": s.RequiredFreeBytes} {
			ch <- prometheus.MustNewConstMetric(capacityBytes, prometheus.GaugeValue, float64(value), key)
		}
	}
	ch <- prometheus.MustNewConstMetric(capacityConcurrency, prometheus.GaugeValue, float64(s.SyncConcurrency), "sync")
	ch <- prometheus.MustNewConstMetric(capacityConcurrency, prometheus.GaugeValue, float64(s.EnrichConcurrency), "enrich")
	ch <- prometheus.MustNewConstMetric(capacityDeferred, prometheus.CounterValue, float64(s.Deferred))
}
