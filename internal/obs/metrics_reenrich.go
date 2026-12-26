package obs

import "github.com/prometheus/client_golang/prometheus"

// The logic re-enrichment pass's progress (jobs.ReenrichWorker), read each
// round. Split into its own file for metrics.go's 800-line ceiling.

type reenrichMetrics struct {
	// stale has no labels; a GaugeVec so a failed count can make it absent.
	stale    *prometheus.GaugeVec
	admitted prometheus.Counter
}

func newReenrichMetrics() reenrichMetrics {
	return reenrichMetrics{
		stale: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: namespace, Subsystem: "enrich", Name: "stale_logic_findings",
			Help: "Open findings whose stored verdict was computed under an older enrichment logic version than the deployed one, at the re-enrichment pass's last count. They still serve the old verdict until the pass re-scores them. Absent before the first count and after a failed one: unknown, never zero left.",
		}, nil),
		admitted: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: namespace, Subsystem: "reenrich", Name: "admitted_total",
			Help: "Findings the logic re-enrichment pass admitted for re-scoring. Its rate is bounded by REENRICH_FINDINGS_PER_MINUTE; read it with graph_enrich_stale_logic_findings for the pass's progress.",
		}),
	}
}

func (r reenrichMetrics) collectors() []prometheus.Collector {
	return []prometheus.Collector{r.stale, r.admitted}
}

// ObserveStaleLogic records the stale-logic count; known false (the count
// failed) removes the reading so it reads unknown, not the last value.
func (m *Metrics) ObserveStaleLogic(n int, known bool) {
	if m == nil {
		return
	}
	if !known {
		m.reenrich.stale.Reset()
		return
	}
	m.reenrich.stale.WithLabelValues().Set(float64(n))
}

// ObserveReenrichAdmitted counts findings the pass admitted.
func (m *Metrics) ObserveReenrichAdmitted(n int) {
	if m == nil || n <= 0 {
		return
	}
	m.reenrich.admitted.Add(float64(n))
}
