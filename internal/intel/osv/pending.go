package osv

// maxPendingBytes caps the reduced answers QueryEach holds for packages still
// waiting on an advisory. A reduced pair costs ~240 B and a record's shared
// fields ~1-2 KB once, so 30 kernel sources over 25k shared advisories hold
// ~125 MB; the cap is a backstop for fleets far past that.
const maxPendingBytes = 512 << 20

// pending is one package's answer while its advisories arrive.
type pending struct {
	remaining int
	answer    Answer
	// ids is how many advisories the package names: its Vulns capacity.
	ids   int
	bytes int64
	// shed: dropped to stay under the cap; answered incomplete, holds nothing.
	shed bool
	rank int
}

// pendingSet is the pass's waiting answers and their accounted bytes
// (pairBytes per reduced pair, sharedBytes once per record still held).
type pendingSet struct {
	max, bytes, peak int64
	state            map[Package]*pending
	refs             map[string]int // record id → pairs holding it
	shed             int
}

// retain keeps p's reduction of v, then sheds answers while over the cap.
func (s *pendingSet) retain(st *pending, v Vuln) {
	if st.shed {
		return
	}
	if st.answer.Vulns == nil {
		st.answer.Vulns = make([]Vuln, 0, st.ids)
		s.add(st, int64(st.ids)*vulnStructBytes)
	}
	r := v.reducedFor(&st.answer.Package)
	st.answer.Vulns = append(st.answer.Vulns, r)
	s.add(st, pairBytes(r)-vulnStructBytes)
	if s.refs[r.ID] == 0 {
		s.bytes += sharedBytes(r)
	}
	s.refs[r.ID]++
	s.peak = max(s.peak, s.bytes)
	for s.bytes > s.max {
		if !s.shedOne() {
			break
		}
	}
}

func (s *pendingSet) add(st *pending, n int64) {
	st.bytes += n
	s.bytes += n
}

// release drops what st holds from the accounting.
func (s *pendingSet) release(st *pending) {
	s.bytes -= st.bytes
	st.bytes = 0
	for _, v := range st.answer.Vulns {
		if s.refs[v.ID]--; s.refs[v.ID] == 0 {
			delete(s.refs, v.ID)
			s.bytes -= sharedBytes(v)
		}
	}
}

// shedOne drops the held answer of the waiting package the caller ranked
// last: it is answered incomplete, so it is not stamped and is asked again.
// The caller's order decides who yields; the OSV refresh passes a fresh
// random order each run, so no package is shed run after run. It reports
// false when nothing is left to shed.
func (s *pendingSet) shedOne() bool {
	var victim *pending
	for _, st := range s.state {
		if !st.shed && st.bytes > 0 && (victim == nil || st.rank > victim.rank) {
			victim = st
		}
	}
	if victim == nil {
		return false
	}
	s.release(victim)
	victim.shed = true
	victim.answer.Vulns = nil
	victim.answer.Incomplete = true
	s.shed++
	return true
}
