package obs

import "github.com/prometheus/client_golang/prometheus"

// Truth case results, pushed by the truth-case re-check (ADR 114) after every
// run. Split into its own file for metrics.go's 800-line ceiling.

func newTruthCases() *prometheus.GaugeVec {
	return prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "truth", Name: "cases",
		Help: "Truth cases by the result of the last re-check run: pass = the probe read the expected answer; fail = it read something else (a case that passed before and fails now is a regression of a fixed bug); unknown = the probe could not read, or Vulngraph marks the field not measured. A rise in fail after a deploy is a regression; a rise in unknown is a read path that stopped working, never a clean bill.",
	}, []string{"result"})
}

// ObserveTruthCases records one re-check run's result counts.
func (m *Metrics) ObserveTruthCases(pass, fail, unknown int) {
	if m == nil {
		return
	}
	m.truthCases.WithLabelValues("pass").Set(float64(pass))
	m.truthCases.WithLabelValues("fail").Set(float64(fail))
	m.truthCases.WithLabelValues("unknown").Set(float64(unknown))
}
