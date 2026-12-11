package graphnative

// recfilter.go — the dialect's recursive relationship filter,
// -[r*1..3 (e, n | WHERE … | {e.a}, {n.b})]->: predicates on each rel and
// intermediate node of a variable-length rel, and the properties its value
// keeps.

import (
	"slices"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

// recFilter is a bound recursive filter. relPred and nodePred are the
// conjuncts on the rel and on the node variable; relSlot and nodeSlot are
// where each hop's rel and node are written while they are evaluated.
type recFilter struct {
	relSlot, nodeSlot int
	relPred, nodePred []*cexpr
	// projectsRels and projectsNodes are set when the filter chooses the
	// properties its rels or nodes keep.
	projectsRels, projectsNodes bool
}

// bindRecFilter binds f for the variable-length rel v. Its variables are
// the only names in scope (measured: an outer variable is "not in scope").
// Each WHERE conjunct must read exactly one of them; a constant one that is
// true is dropped, as the graph engine folds it.
func (b *binder) bindRecFilter(f *cypher.RecursiveFilter, v *varInfo, relTables, nodeTables []int) *recFilter {
	rf := &recFilter{relSlot: b.newSlot(), nodeSlot: b.newSlot()}
	relV := &varInfo{name: f.RelVariable, slot: rf.relSlot, k: tRel, tables: relTables, set: v.set}
	nodeV := &varInfo{name: f.NodeVariable, slot: rf.nodeSlot, k: tNode, tables: nodeTables, set: v.midSet}
	saved, savedAgg := b.sc, b.agg
	b.sc = newScope()
	b.sc.declare(relV)
	b.sc.declare(nodeV)
	// An aggregate binds here only to be refused below, as the graph engine binds
	// it before refusing the conjunct.
	b.agg = &aggCollector{b: b}
	defer func() { b.sc, b.agg = saved, savedAgg }()
	if f.Where != nil {
		for _, c := range splitAnd(f.Where) {
			e := b.predicate(c)
			onRel, onNode := slices.Contains(e.deps, rf.relSlot), slices.Contains(e.deps, rf.nodeSlot)
			switch {
			case hasParameter(c):
				// The graph engine splits a parameter out as its own predicate
				// (measured: "Cannot evaluate $_12_ …").
				fail(ClassRejected, "Binder exception: Cannot evaluate %s because it does not depend on %s or %s. Treating it as a node or relationship predicate is ambiguous.", firstParameter(c), f.NodeVariable, f.RelVariable)
			case onRel && onNode:
				fail(ClassRejected, "Binder exception: Cannot evaluate %s because it depends on both %s and %s.", e.name, f.NodeVariable, f.RelVariable)
			case onRel:
				rf.relPred = append(rf.relPred, e)
			case onNode:
				rf.nodePred = append(rf.nodePred, e)
			case isConstant(c):
				if b.constantValue(e) != true {
					rf.relPred = append(rf.relPred, e) // false refuses every hop (measured)
				}
			default:
				fail(ClassRejected, "Binder exception: Cannot evaluate %s because it does not depend on %s or %s. Treating it as a node or relationship predicate is ambiguous.", e.name, f.NodeVariable, f.RelVariable)
			}
		}
	}
	rf.projectsRels, rf.projectsNodes = f.RelProjection != nil, f.NodeProjection != nil
	if f.RelProjection != nil {
		v.set = b.sets.internNames(b.cat, false, relTables, b.recProjection(f.RelProjection))
	}
	if f.NodeProjection != nil {
		v.midSet = b.sets.internNames(b.cat, true, nodeTables, b.recProjection(f.NodeProjection))
	}
	return rf
}

// recProjection binds {e.a, e.b}: property names of a filter variable (an
// alias is ignored, measured).
func (b *binder) recProjection(items *cypher.ProjectionItems) []string {
	if items.Star {
		fail(ClassRuntime, "bindExpression(STAR).")
	}
	names := []string{}
	for _, it := range items.Items {
		pa, ok := it.Expr.(*cypher.PropertyAccess)
		isVar := false
		if ok {
			_, isVar = pa.Subject.(*cypher.Variable)
		}
		if !ok || !isVar || pa.Key == "*" {
			fail(ClassRejected, "Binder exception: Unsupported projection item %s on recursive rel.", b.expr(it.Expr).name)
		}
		b.property(pa) // refuses an unknown property, named for its variable
		if !slices.Contains(names, pa.Key) {
			names = append(names, pa.Key)
		}
	}
	return names
}

// isConstant reports whether e reads no variable, parameter or aggregate.
func isConstant(e cypher.Expr) bool {
	constant := true
	walkExpr(e, func(x cypher.Expr) bool {
		switch y := x.(type) {
		case *cypher.Variable, *cypher.Parameter, *cypher.PatternExpr, *cypher.Subquery,
			*cypher.Lambda, *cypher.Quantifier, *cypher.ListComprehension, *cypher.PatternComprehension:
			constant = false
		case *cypher.FunctionCall:
			if isAggregate(y.Name) {
				constant = false
			}
		}
		return constant
	})
	return constant
}

func hasParameter(e cypher.Expr) bool { return firstParameter(e) != "" }

// firstParameter names the first parameter e reads, "" when none.
func firstParameter(e cypher.Expr) string {
	name := ""
	walkExpr(e, func(x cypher.Expr) bool {
		if p, ok := x.(*cypher.Parameter); ok && name == "" {
			name = "$" + p.Name
		}
		return name == ""
	})
	return name
}

// relOK reports whether a hop's rel passes the filter.
func (s *matchSink) relOK(f *recFilter, e relRef) bool {
	if f == nil || len(f.relPred) == 0 {
		return true
	}
	s.row[f.relSlot] = e
	return s.allTrue(f.relPred)
}

// nodeOK reports whether a node passes the filter.
func (s *matchSink) nodeOK(f *recFilter, n nodeRef) bool {
	if f == nil || len(f.nodePred) == 0 {
		return true
	}
	s.row[f.nodeSlot] = n
	return s.allTrue(f.nodePred)
}

func (s *matchSink) allTrue(preds []*cexpr) bool {
	for _, p := range preds {
		if p.eval(s.r, s.row) != true {
			return false
		}
	}
	return true
}
