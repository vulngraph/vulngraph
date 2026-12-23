package obs

import "github.com/prometheus/client_golang/prometheus"

// RegisterMigrationWait exports graph_worker_waiting_for_migrations: 1 while the
// worker is held at start-up because the database schema is behind the binary,
// else 0. waiting is read at scrape time.
func (m *Metrics) RegisterMigrationWait(waiting func() bool) {
	m.reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: namespace, Subsystem: "worker", Name: "waiting_for_migrations",
		Help: "1 while the worker is held at start-up waiting for the migrate job to apply database migrations: it runs no syncs, correlation or graph build until then. Alert when it stays 1.",
	}, func() float64 {
		if waiting() {
			return 1
		}
		return 0
	}))
}
