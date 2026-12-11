package graphstore

// MemoryBytes is the loaded graph's approximate heap footprint
// (graphmem.Snapshot.MemoryBytes, within 35% of the measured heap at scale),
// and 0 before anything is loaded: unknown, never a measured empty graph.
func (e *nativeEngine) MemoryBytes() int64 {
	snap := e.store.Current()
	if snap == nil {
		return 0
	}
	return snap.MemoryBytes()
}
