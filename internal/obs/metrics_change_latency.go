package obs

import (
	"github.com/prometheus/client_golang/prometheus"
)

// Change-to-finding latency: how long a cloud change takes to reach the
// findings, measured from the change itself (its CloudTrail event time, as the
// change probe found it). Split into its own file for metrics.go's 800-line
// ceiling.

// Stages of graph_change_latency_seconds.
const (
	// ChangeStageRecorded: the sync that read the change has recorded and
	// resolved its findings.
	ChangeStageRecorded = "findings_recorded"
	// ChangeStageScored: a finding that sync created or changed has been scored.
	ChangeStageScored = "finding_scored"
)

// Outcomes of graph_change_probe_scopes_total.
const (
	ChangeProbeChanged = "changed"
	ChangeProbeQuiet   = "quiet"
	ChangeProbeUnread  = "unread"
)

type changeMetrics struct {
	latency   *prometheus.HistogramVec
	probes    *prometheus.CounterVec
	overspend prometheus.Counter
}

func newChangeMetrics() changeMetrics {
	return changeMetrics{
		latency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: namespace, Subsystem: "change", Name: "latency_seconds",
			Help: "Seconds from a cloud change (the earliest CloudTrail write the change probe found since the scope's last read) to a stage of its processing: findings_recorded = the sync that read it recorded and resolved its findings; finding_scored = a finding that sync created or changed was scored. Sampled only for syncs a change probe asked for: a periodic sweep does not know when its changes happened. The target is 15 to 30 minutes at finding_scored.",
			// 1 min … ~8.5 h: the top buckets keep a regression to the periodic
			// sweep's hours visible instead of folding it into +Inf.
			Buckets: prometheus.ExponentialBuckets(60, 1.5, 15),
		}, []string{"stage"}),
		probes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: namespace, Subsystem: "change", Name: "probe_scopes_total",
			Help: "AWS scopes the change probe looked at, by outcome: changed = written since the last read (a sync is scheduled); quiet = history read in full, no write; unread = the history could not be read in full, so nothing is known and the scope keeps its periodic schedule. A persistent unread share is a blind spot of the probe, never a clean estate.",
		}, []string{"outcome"}),
		overspend: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: namespace, Subsystem: "change", Name: "sync_budget_exhausted_total",
			Help: "Change probes that found a write but asked for no sync, because the account had already used its hourly budget of change-triggered syncs. The account falls back to its periodic schedule; a steady rate here is an account whose writes the probe cannot tell from churn.",
		}),
	}
}

func (c changeMetrics) collectors() []prometheus.Collector {
	return []prometheus.Collector{c.latency, c.probes, c.overspend}
}

// ObserveChangeLatency records one change reaching stage after seconds.
func (m *Metrics) ObserveChangeLatency(stage string, seconds float64) {
	if m == nil {
		return
	}
	m.change.latency.WithLabelValues(stage).Observe(seconds)
}

// ObserveChangeSyncBudgetExhausted counts one probe whose write waits for the
// periodic sweep because its account used its change-triggered sync budget.
func (m *Metrics) ObserveChangeSyncBudgetExhausted() {
	if m == nil {
		return
	}
	m.change.overspend.Inc()
}

// ObserveChangeProbe counts n scopes with the given probe outcome.
func (m *Metrics) ObserveChangeProbe(outcome string, n int) {
	if m == nil || n <= 0 {
		return
	}
	m.change.probes.WithLabelValues(outcome).Add(float64(n))
}
