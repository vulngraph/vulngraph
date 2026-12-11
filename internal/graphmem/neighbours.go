package graphmem

// Neighbours is Expand without the iterator: n's edge ids for the rel in
// the direction, ascending, and the endpoint array indexed by edge id that
// holds each edge's node at the other end, on label nbrLabel. Both are
// empty when n's label is not the rel's endpoint on that side. A
// variable-length walk visits thousands of nodes per row over every rel
// table, and an iterator per visit is most of its cost. The slices belong
// to the snapshot: read them, never write them.
func (s *Snapshot) Neighbours(n NodeRef, r RelID, dir Direction) (edges, nbr []uint32, nbrLabel LabelID) {
	return s.adjacency(n, r, dir)
}
