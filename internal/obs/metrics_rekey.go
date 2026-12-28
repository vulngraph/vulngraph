package obs

import "github.com/prometheus/client_golang/prometheus"

// Outcomes of carrying a re-keyed finding's human state (internal/jobs
// rekey_carry.go), the label values of graph_rekey_carries_total.
const (
	RekeyCarried       = "carried"
	RekeyFailed        = "failed"
	RekeyNoPredecessor = "no_predecessor"
)

func newRekeyCarry() *prometheus.CounterVec {
	return prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace, Subsystem: "rekey", Name: "carries_total",
		Help: "Re-keyed findings (a package whose distro release joined its purl) by what carrying their predecessor's human state did: carried = suppression, verdict, notes, alert mark, reasoning and code-fix links copied and the pair recorded; failed = a copy failed, the finding was recorded without it, and the next re-observation or refresh_osv's reconcile retries it; no_predecessor = none was ever recorded. A failed count that keeps rising is state stranded on the old findings.",
	}, []string{"outcome"})
}

// ObserveRekeyCarry counts n re-keyed findings by the Rekey* outcome.
func (m *Metrics) ObserveRekeyCarry(outcome string, n int) {
	if m == nil || n <= 0 {
		return
	}
	m.rekeyCarry.WithLabelValues(outcome).Add(float64(n))
}
