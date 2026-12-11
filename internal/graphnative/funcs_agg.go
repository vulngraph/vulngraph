package graphnative

// funcs_agg.go — the dialect's percentile aggregates.

import (
	"math"
	"slices"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

// percentile binds PERCENTILECONT(x, p) and PERCENTILEDISC(x, p): x numeric
// and p a constant between 0 and 1 (named as the dialect names them, measured:
// PERCENTILECONT(x,0.500000)).
func (b *binder) percentile(name string, arg *cexpr, args []cypher.Expr) (float64, ename) {
	if !arg.k.numeric() && arg.k != tAny {
		fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s,DOUBLE)", name, typeName(arg))
	}
	if len(args) != 2 {
		fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments.", name)
	}
	p := b.expr(args[1])
	if p.k != tDouble {
		// An integer percentile is not cast (measured: percentilecont(x, 1)
		// is refused).
		fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s,%s)\nExpected: (DOUBLE,DOUBLE) -> DOUBLE", name, typeName(arg), typeName(p))
	}
	if len(p.deps) > 0 || hasParameter(args[1]) {
		fail(ClassRejected, "Binder exception: The percentile of %s must be a constant.", name)
	}
	f, ok := b.constantValue(p).(float64)
	if !ok || f < 0 || f > 1 {
		fail(ClassRejected, "Binder exception: %s percentile must be between 0.0 and 1.0.", map[string]string{"PERCENTILECONT": "percentileCont", "PERCENTILEDISC": "percentileDisc"}[name])
	}
	return f, nameOf(arg.name, ",", p.name)
}

// percentileOf is the p-th percentile of vals: interpolated between the two
// closest ranks (cont) or the first value at or past it (disc).
func percentileOf(r *runner, vals []any, p float64, cont bool) any {
	if len(vals) == 0 {
		return nil
	}
	sorted := slices.Clone(vals)
	slices.SortFunc(sorted, func(a, b any) int {
		r.tick()
		return r.sortCompare(a, b)
	})
	if !cont {
		i := max(int(math.Ceil(p*float64(len(sorted))))-1, 0)
		return sorted[i]
	}
	pos := p * float64(len(sorted)-1)
	lo, hi := int(math.Floor(pos)), int(math.Ceil(pos))
	a, c := toFloat(sorted[lo]), toFloat(sorted[hi])
	return a + (c-a)*(pos-float64(lo))
}
