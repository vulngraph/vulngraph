package graphstore

import "sync"

// signalDeltaMax is the most changed resources the delta names. Past it the
// delta reports unknown and the consumer falls back to checking everything.
// The consumer hydrates every open finding on these resources, so the bound is
// on that read, not on what the graph can track.
const signalDeltaMax = 2000

// servedSignal is the part of NodeSignals an enrichment fingerprint reads.
type servedSignal struct {
	exposed bool
	hops    int
	privesc int
}

func servedOf(sig NodeSignals) servedSignal {
	return servedSignal{exposed: sig.Exposed, hops: sig.InternetHops, privesc: sig.PrivescCount}
}

// signalDelta accumulates the resources whose served signals changed. It and
// the change markers share one lock, so a reader never sees identifiers from a
// change that has begun without also seeing that it is in flight.
type signalDelta struct {
	mu sync.Mutex
	// from is the generation after which every change is recorded here.
	from     uint64
	ids      map[string]struct{}
	overflow bool
	changing bool
}

// beginSignalChange marks that what NodeSignals serves is about to change. A
// change that fails leaves the marker set until a later change completes, so
// nothing is read as settled in between.
func (s *Service) beginSignalChange() {
	s.delta.mu.Lock()
	defer s.delta.mu.Unlock()
	s.delta.changing = true
	s.signalGen.Add(1)
}

// endSignalChange marks that the signal cache holds the new values.
func (s *Service) endSignalChange() {
	s.delta.mu.Lock()
	defer s.delta.mu.Unlock()
	s.signalGen.Add(1)
	s.delta.changing = false
}

// noteSignalChange records one resource whose served signals differ. It
// reports false once the delta has overflowed, so a caller can stop comparing.
func (s *Service) noteSignalChange(id string) bool {
	d := &s.delta
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.overflow {
		return false
	}
	if _, seen := d.ids[id]; !seen && len(d.ids) >= signalDeltaMax {
		d.overflow, d.ids = true, nil
		return false
	}
	if d.ids == nil {
		d.ids = map[string]struct{}{}
	}
	d.ids[id] = struct{}{}
	return true
}

// TakeSignalDelta returns every resource whose served exposure, internet reach
// or privilege-escalation count changed after generation since, and the
// generation that set describes. The set may name resources that did not
// change; it never omits one that did.
//
// ok is false when the set is not known: the graph is not ready, a change is in
// flight, more than signalDeltaMax resources changed, or since predates what
// was recorded. Unknown is not empty.
//
// A settled call starts a new accumulation at the returned generation, whether
// or not it was ok, so a caller that cannot act on the result must check
// everything before it relies on a later delta.
func (s *Service) TakeSignalDelta(since uint64) (ids []string, generation uint64, ok bool) {
	ready := s.Ready()
	d := &s.delta
	d.mu.Lock()
	defer d.mu.Unlock()
	generation = s.signalGen.Load()
	if d.changing {
		return nil, generation, false
	}
	ok = ready && !d.overflow && since >= d.from
	if ok {
		ids = make([]string, 0, len(d.ids))
		for id := range d.ids {
			ids = append(ids, id)
		}
	}
	d.from, d.ids, d.overflow = generation, nil, false
	return ids, generation, ok
}

// servedSignals snapshots what the signal cache serves, for comparison after
// it is rebuilt. Nil once the delta has overflowed: nothing more can be added.
func (s *Service) servedSignals() map[string]servedSignal {
	s.delta.mu.Lock()
	overflow := s.delta.overflow
	s.delta.mu.Unlock()
	if overflow {
		return nil
	}
	served := map[string]servedSignal{}
	s.nodeSignalsCache.Range(func(k, v any) bool {
		served[k.(string)] = servedOf(v.(NodeSignals))
		return true
	})
	return served
}

// noteServedChanges records every resource whose cache entry differs from
// before, was added, or was removed. before is consumed.
func (s *Service) noteServedChanges(before map[string]servedSignal) {
	if before == nil {
		// The delta had already overflowed when the snapshot was taken.
		return
	}
	open := true
	s.nodeSignalsCache.Range(func(k, v any) bool {
		id := k.(string)
		old, had := before[id]
		delete(before, id)
		if !had || old != servedOf(v.(NodeSignals)) {
			open = s.noteSignalChange(id)
		}
		return open
	})
	for id := range before {
		if !open {
			return
		}
		open = s.noteSignalChange(id)
	}
}
