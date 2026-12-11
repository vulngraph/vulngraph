package graphnative

// star.go — the dialect's n.* projection item: one column per property.

import "github.com/vulngraph/vulngraph/internal/cypher"

// starItems expands a projection item n.* into one item per property of n,
// each named as the graph engine names it (measured: n.id, n.name, … for a node or
// rel; STRUCT_EXTRACT(s,a) for a struct; an alias on n.* is ignored). It
// returns nil for any other item.
func (b *binder) starItems(e cypher.Expr) []*cypher.PropertyAccess {
	pa, ok := e.(*cypher.PropertyAccess)
	if !ok || pa.Key != "*" {
		return nil
	}
	s := b.expr(pa.Subject)
	var keys []string
	switch {
	case (s.k == tNode || s.k == tRel) && s.v != nil:
		if s.v.unwound {
			// An unwound node is a struct to the dialect, its internal id and
			// label leading (measured).
			keys = append(keys, "_ID", "_LABEL")
		}
		keys = append(keys, b.sets.list[s.v.set].names...)
	case s.k == tStruct:
		keys = s.fields
	default:
		fail(ClassRejected, "Binder exception: Cannot bind property for expression %s with type %s.", s.name, starSubjectType(s))
	}
	out := make([]*cypher.PropertyAccess, len(keys))
	for i, k := range keys {
		out[i] = &cypher.PropertyAccess{Subject: pa.Subject, Key: k, Pos: pa.Pos}
	}
	return out
}

// starSubjectType is the dialect's expression type for a subject n.* cannot expand.
func starSubjectType(s *cexpr) string {
	switch {
	case s.k == tRecRel && s.v != nil && s.v.recLen != "" && s.v.recLen != s.v.name+"._LENGTH":
		return "PATH"
	case s.k == tRecRel:
		return "PATTERN"
	}
	return "PROPERTY"
}
