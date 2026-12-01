package jobs

import (
	"sync"
	"time"
)

// driftSweepSafetyInterval is the longest the drift sweep goes without walking
// the corpus, whatever the graph says.
//
// The walk recomputes every open finding's enrichment fingerprint. Its graph
// inputs (exposure, internet reach, privilege-escalation count) are covered by
// the graph's signal generation. Its other inputs are not: a finding row
// changed by a writer whose follow-up enqueue was lost to a crash, a
// ClickHouse fallback read for a resource the graph does not hold whose edge
// aged out with no writer, and the 24-hour freshness backstop, which is only
// evaluated by walking. Those were repaired within one 15-minute tick; they are
// now repaired within this interval.
const driftSweepSafetyInterval = time.Hour

// signalGenerationSource is the optional half of a GraphContextProvider that
// can say whether the graph inputs of a fingerprint may have changed.
// graphstore.Service implements it.
type signalGenerationSource interface {
	SignalGeneration() (generation uint64, ok bool)
}

// driftSweepGate decides whether a new drift pass can find anything a completed
// pass did not. It holds process state only: after a restart the first pass
// always walks. A nil gate never skips.
type driftSweepGate struct {
	generation func() (uint64, bool)
	now        func() time.Time

	mu sync.Mutex
	// The pass in flight, identified by its cutoff, and the generation read
	// before its first page.
	passBefore time.Time
	passGen    uint64
	// The last pass that started and finished under one generation, and when
	// it started.
	cleanGen uint64
	cleanAt  time.Time
}

func newDriftSweepGate(graph GraphContextProvider) *driftSweepGate {
	source, ok := graph.(signalGenerationSource)
	if !ok {
		return nil
	}
	return &driftSweepGate{generation: source.SignalGeneration, now: time.Now}
}

// redundant reports whether a pass starting now would recheck findings against
// the same graph signals a completed pass already saw, within the safety
// interval. An unknown generation is not an unchanged one.
func (g *driftSweepGate) redundant() bool {
	if g == nil {
		return false
	}
	gen, ok := g.generation()
	g.mu.Lock()
	defer g.mu.Unlock()
	return ok && !g.cleanAt.IsZero() && gen == g.cleanGen && g.now().Sub(g.cleanAt) < driftSweepSafetyInterval
}

// started records the generation a new pass begins under. Call it before the
// pass reads its first page.
func (g *driftSweepGate) started(before time.Time) {
	if g == nil {
		return
	}
	gen, ok := g.generation()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.passBefore, g.passGen = time.Time{}, 0
	if ok {
		g.passBefore, g.passGen = before, gen
	}
}

// finished records a completed pass. It counts only when this process saw the
// pass start and the generation is the one it started under: a pass resumed
// after a restart, or one the graph changed under, proves nothing about the
// current signals.
func (g *driftSweepGate) finished(before time.Time) {
	if g == nil {
		return
	}
	gen, ok := g.generation()
	g.mu.Lock()
	defer g.mu.Unlock()
	if ok && !g.passBefore.IsZero() && g.passBefore.Equal(before) && gen == g.passGen {
		g.cleanGen, g.cleanAt = gen, before
	}
	g.passBefore, g.passGen = time.Time{}, 0
}
