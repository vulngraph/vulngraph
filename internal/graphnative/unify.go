package graphnative

// unify.go — the common type the dialect casts a list literal's elements, CASE's
// results and COALESCE's arguments to, and the CAST it names each cast by.

// unifyMode picks the target as the dialect does for each form (measured):
// a list, COALESCE or IFNULL takes its first non-STRING type, so ['a', 1]
// fails as "expected INT64"; CASE takes its first type, so
// THEN 'x' ELSE 1 casts 1 to STRING. Numbers widen to the widest in both.
type unifyMode int

const (
	unifyList unifyMode = iota
	unifyCase
)

// unify casts items to their common type in place and returns it.
func unify(items []*cexpr, mode unifyMode) kind {
	target := tAny
	allNumeric := true
	for _, it := range items {
		if it.k != tAny && !it.k.numeric() {
			allNumeric = false
		}
	}
	for _, it := range items {
		k := it.k
		switch {
		case k == tAny:
		case allNumeric && target != tAny:
			target = numericJoin(target, k)
		case target == tAny && (mode == unifyCase || k != tString):
			target = k
		case target.numeric() && k.numeric():
			target = numericJoin(target, k)
		case target == tDate && k == tTimestamp:
			target = tTimestamp // measured: [date, timestamp] casts the date
		}
	}
	if target == tAny {
		for _, it := range items {
			if it.k != tAny {
				target = it.k
				break
			}
		}
	}
	for i, it := range items {
		items[i] = castTo(it, target)
	}
	return target
}

// castTo is e implicitly cast to k: numbers widen, anything but a node,
// rel or path becomes a STRING; any other cast is refused, as the graph engine's
// binder refuses it.
func castTo(e *cexpr, k kind) *cexpr {
	switch {
	case e.k == k || e.k == tAny || k == tAny:
		return e
	case e.k.numeric() && k.numeric():
	case e.k == tDate && k == tTimestamp:
	case k == tString && e.k != tNode && e.k != tRel && e.k != tRecRel:
	default:
		fail(ClassRejected, "Binder exception: Expression %s has data type %s but expected %s. Implicit cast is not supported.", e.name, e.k, k)
	}
	inner := e
	// A numeric cast to a type that is not wider (DOUBLE to INT64, INT64 to
	// INT8) rounds and range-checks as CAST does; widen would truncate.
	narrowing := e.k.numeric() && k.numeric() && numericJoin(e.k, k) != k
	return &cexpr{k: k, name: castName(e, k), deps: e.deps, elem: e.elem, eval: func(r *runner, row []any) any {
		v := inner.eval(r, row)
		if k == tString {
			return r.text(v)
		}
		if k.temporal() || (narrowing && v != nil) {
			return r.castValue(v, k)
		}
		return widen(v, k)
	}}
}

// distinctKinds reports whether two known kinds differ beyond numeric width.
func distinctKinds(a, b kind) bool {
	return a != tAny && b != tAny && a != b && (!a.numeric() || !b.numeric())
}
