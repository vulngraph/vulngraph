package obs

// Per-check evaluability, pushed by every sync. Split out of metrics.go for
// its 800-line ceiling.

// CheckEvaluability is one check's ability to see the estate it grades, for one
// connector: how many assets it applied to, and how many of those carried
// enough data for its predicate to reach a conclusion.
type CheckEvaluability struct {
	CheckID    string
	Applicable int
	Evaluable  int
}

// ObserveCheckEvaluability records one connector's per-check evaluability and
// republishes the estate-wide gauges.
//
// Readings are kept per connector and summed rather than Set directly: a check
// like aws-ec2-public-ip applies across every AWS connector, so a plain Set
// would leave the gauge showing whichever account synced last — the same
// last-writer-wins mistake that makes an average look healthy while one account
// is completely dark.
func (m *Metrics) ObserveCheckEvaluability(connectorID string, stats []CheckEvaluability) {
	if m == nil || connectorID == "" {
		return
	}
	m.evalMu.Lock()
	defer m.evalMu.Unlock()
	if m.evalByConnector == nil {
		m.evalByConnector = map[string]map[string]CheckEvaluability{}
	}
	byCheck := make(map[string]CheckEvaluability, len(stats))
	for _, s := range stats {
		byCheck[s.CheckID] = s
	}
	m.evalByConnector[connectorID] = byCheck

	totals := map[string]CheckEvaluability{}
	for _, conn := range m.evalByConnector {
		for id, s := range conn {
			t := totals[id]
			t.Applicable += s.Applicable
			t.Evaluable += s.Evaluable
			totals[id] = t
		}
	}
	for id, t := range totals {
		m.checkApplicable.WithLabelValues(id).Set(float64(t.Applicable))
		ratio := 1.0 // nothing applies: idle, not blind
		if t.Applicable > 0 {
			ratio = float64(t.Evaluable) / float64(t.Applicable)
		}
		m.checkEvaluable.WithLabelValues(id).Set(ratio)
	}
}
