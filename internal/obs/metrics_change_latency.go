package obs

import (
	"github.com/prometheus/client_golang/prometheus"
)

// Change-to-finding latency: how long a change takes to reach each stage of
// the pipeline, measured from the change's origin (ChangeOrigin*). Split into
// its own file for metrics.go's 800-line ceiling.

// Stages of graph_change_latency_seconds.
const (
	// ChangeStageRecorded: the sync that read the change has recorded and
	// resolved its findings.
	ChangeStageRecorded = "findings_recorded"
	// ChangeStagePartialCorrelated: the first partial correlate covering the
	// assets that sync changed has completed.
	ChangeStagePartialCorrelated = "partial_correlated"
	// ChangeStageGraphVisible: a graph rebuild that read the load-set marker after that sync's
	// writes landed has finished, so the served graph holds them.
	ChangeStageGraphVisible = "graph_visible"
	// ChangeStageScored: a finding that sync created or changed has been scored.
	ChangeStageScored = "finding_scored"
)

// Origins of graph_change_latency_seconds: where a sample's clock starts.
const (
	// ChangeOriginCloudTrail: the earliest CloudTrail write the change probe
	// found since the scope's last read, for a sync that read every changed
	// scope in full.
	ChangeOriginCloudTrail = "cloudtrail"
	// ChangeOriginWebhook: a provider webhook's arrival.
	ChangeOriginWebhook = "webhook"
	// ChangeOriginSync: the start of a sync nothing told the change time to
	// (periodic, manual, or a probed one that missed a changed scope). Its
	// samples measure the pipeline only, never the time since the change.
	ChangeOriginSync = "sync"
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
			Help: "Seconds from a change's origin to a stage of its processing. origin: cloudtrail = the earliest CloudTrail write the change probe found since the scope's last read; webhook = the provider webhook's arrival; sync = the sync's own start, for a sync that does not know when its changes happened (periodic, manual), so it measures the pipeline only. stage: findings_recorded = the sync recorded and resolved its findings; partial_correlated = the first partial correlate over the assets it changed completed; graph_visible = a graph rebuild that read the load-set marker after its writes landed finished; finding_scored = a finding it created or changed was scored. The target is 15 to 30 minutes at finding_scored for origin cloudtrail.",
			// 1 min … ~8.5 h: the top buckets keep a regression to the periodic
			// sweep's hours visible instead of folding it into +Inf.
			Buckets: prometheus.ExponentialBuckets(60, 1.5, 15),
		}, []string{"stage", "origin"}),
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

// ObserveChangeLatency records one change from origin reaching stage after
// seconds.
func (m *Metrics) ObserveChangeLatency(stage, origin string, seconds float64) {
	if m == nil {
		return
	}
	m.change.latency.WithLabelValues(stage, origin).Observe(seconds)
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
