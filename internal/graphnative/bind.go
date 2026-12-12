package graphnative

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

// DefaultMaxPathDepth is the dialect's var_length_extend_max_depth default: the
// upper bound of an unbounded [*], and the largest explicit one.
const DefaultMaxPathDepth = 30

// Options shape a compilation.
type Options struct {
	// MaxPathDepth caps variable-length paths; 0 means DefaultMaxPathDepth.
	// graphstore's untrusted lane sets cypherMaxPathDepth.
	MaxPathDepth int
	// Params are the parameter values the query will run with, used for
	// their types only. A parameter absent here binds as NULL.
	Params map[string]any
}

// MaxPlanSlots caps the slots a query binds across its branches: one per
// variable, projected item, aggregate and lambda parameter. Each costs the
// plan a few hundred bytes, and WITH * multiplies them (every star projects
// every variable in scope), so the parser's syntax-node cap does not bound
// them. The shipped corpus binds at most 26.
const MaxPlanSlots = 10_000

// tooManySlotsMessage refuses a query past MaxPlanSlots.
var tooManySlotsMessage = fmt.Sprintf("Binder exception: the query binds more than %d variables and projected items, the limit.", MaxPlanSlots)

// readOnlyMessage is the reason a write is refused with.
const readOnlyMessage = "the engine plans this query as a write; only read-only queries are permitted"

// Compile parses and binds a query. It stops, with the interrupted error,
// once ctx is done.
func Compile(ctx context.Context, cat *Catalog, query string, opts Options) (plan *Plan, err error) {
	if ctx.Err() != nil {
		return nil, newError(ClassInterrupted, interruptedMessage)
	}
	q, perr := cypher.ParseContext(ctx, query)
	if perr != nil {
		if ctx.Err() != nil {
			return nil, newError(ClassInterrupted, interruptedMessage)
		}
		var ce *cypher.Error
		if errors.As(perr, &ce) && ce.Code == cypher.CodeNotReadOnly {
			return nil, newError(ClassReadOnly, readOnlyMessage)
		}
		return nil, newError(ClassRejected, "Parser exception: %s", perr.Error())
	}
	if opts.MaxPathDepth <= 0 {
		opts.MaxPathDepth = DefaultMaxPathDepth
	}
	defer func() {
		if rec := recover(); rec != nil {
			plan, err = nil, recovered(ctx, rec)
		}
	}()
	// fold evaluates constants at bind time: bounded by ctx, and by a pool
	// of its own that a costly constant leaves to run time (foldBudget).
	fold := &runner{ctx: ctx, pool: NewMemPool(foldBytes), folding: true}
	if d, ok := ctx.Deadline(); ok {
		fold.deadline = d
	}
	plan = &Plan{sets: newPropSets(), cat: cat}
	params := map[string]any{}
	for k, v := range opts.Params {
		if pv, err := paramValue(v); err == nil {
			params[k] = pv
		}
	}
	branches := append([]*cypher.SingleQuery{q.Head}, unionQueries(q)...)
	for i, sq := range branches {
		b := &binder{cat: cat, opts: opts, sets: plan.sets, params: params, sc: newScope(), src: query, plan: plan, fold: fold}
		sp, cols := b.bindSingle(sq)
		if i == 0 {
			for _, c := range cols {
				plan.cols = append(plan.cols, cutNUL(c))
			}
		} else if len(cols) != len(plan.cols) {
			fail(ClassRejected, "Binder exception: The number of columns to union/union all must be the same.")
		}
		plan.branches = append(plan.branches, sp)
	}
	for _, u := range q.Unions {
		plan.unionAll = append(plan.unionAll, u.All)
	}
	return plan, nil
}

func unionQueries(q *cypher.Query) []*cypher.SingleQuery {
	out := make([]*cypher.SingleQuery, len(q.Unions))
	for i, u := range q.Unions {
		out[i] = u.Query
	}
	return out
}

// varInfo is one bound name.
type varInfo struct {
	name string
	slot int
	k    kind
	elem kind // list element kind
	// tables are the candidate catalog tables of a node or rel variable,
	// or of a variable-length rel's rels.
	tables []int
	set    int // the property set a node, rel or recursive rel renders with
	midSet int // a variable-length rel's intermediate-node set
	// path describes a path or variable-length rel for length() naming.
	recLen string // the dialect's name for its length: "r._LENGTH" or "+(n,r._LENGTH)"
	fixed  int    // a path variable's fixed hop count
	// unwound marks a variable bound by UNWIND: The graph engine reads a property of
	// an unwound node as a struct field, and names it STRUCT_EXTRACT(w,id)
	// (measured).
	unwound bool
	// fields are a struct variable's keys, when known at bind time.
	fields []string
	// ends are a rel variable's FROM and TO node variable names.
	ends [2]string
	// lambdaParam marks a lambda's parameter.
	lambdaParam bool
	// projectedSet marks a lambda parameter over a recursive filter's
	// projected nodes or rels: only set's keys exist on it.
	projectedSet bool
}

type scope struct {
	vars  map[string]*varInfo
	order []string
}

func newScope() *scope { return &scope{vars: map[string]*varInfo{}} }

func (s *scope) declare(v *varInfo) {
	if _, ok := s.vars[v.name]; !ok {
		s.order = append(s.order, v.name)
	}
	s.vars[v.name] = v
}

// binder resolves one single query.
type binder struct {
	cat    *Catalog
	opts   Options
	sets   *propSets
	params map[string]any
	nslots int
	sc     *scope
	agg    *aggCollector // set while binding an aggregating projection's items
	src    string        // the query text, for messages that quote it
	plan   *Plan
	// refs counts each name's appearances in the single query (reach.go),
	// and setSemantics is set while binding a MATCH whose rows nothing
	// downstream counts.
	refs         map[string]int
	setSemantics bool
	// projected maps an expression's printed form to the projected value an
	// ORDER BY after DISTINCT or aggregation reads instead.
	projected map[string]*cexpr
	// hiddenLambdas are enclosing lambdas' parameters, out of scope in a
	// nested lambda.
	hiddenLambdas map[string]bool
	// fold is the runner constants are evaluated with at bind time; its
	// ticks also bound the binding itself by the compile's context.
	fold *runner
}

// newSlot allocates a row slot, refusing the query past MaxPlanSlots.
func (b *binder) newSlot() int {
	if b.plan.slots >= MaxPlanSlots {
		fail(ClassRejected, "%s", tooManySlotsMessage)
	}
	b.plan.slots++
	b.nslots++
	return b.nslots - 1
}

func (b *binder) bindSingle(sq *cypher.SingleQuery) (*singlePlan, []string) {
	sp := &singlePlan{}
	var cols []string
	b.refs = countRefs(sq)
	for i, c := range sq.Clauses {
		b.fold.tick()
		switch c := c.(type) {
		case *cypher.Match:
			b.setSemantics = setSemanticsAfter(sq.Clauses, i)
			sp.stages = append(sp.stages, b.bindMatch(c))
			b.setSemantics = false
		case *cypher.Unwind:
			e := b.expr(c.Expr)
			if e.k != tList && e.k != tAny {
				fail(ClassRejected, "Binder exception: %s has data type %s but LIST was expected.", e.name, e.k)
			}
			v := &varInfo{name: c.Variable, slot: b.newSlot(), k: e.elem, fields: e.fields}
			if e.elemV != nil {
				cp := *e.elemV
				cp.name, cp.slot = c.Variable, v.slot
				v = &cp
			}
			v.unwound = true
			b.sc.declare(v)
			sp.stages = append(sp.stages, &unwindStage{e: e, slot: v.slot})
		case *cypher.With:
			st, _, _ := b.bindProjection(c.Projection, c.Where, false)
			sp.stages = append(sp.stages, st...)
		case *cypher.Return:
			st, out, names := b.bindProjection(c.Projection, nil, true)
			sp.stages = append(sp.stages, st...)
			sp.out, cols = out, names
		}
	}
	sp.nslots = b.nslots
	return sp, cols
}

// projItem is one projected value and the slot it is written to.
type projItem struct {
	e    *cexpr
	slot int
}

// bindProjection binds WITH or RETURN: items, then aggregation, DISTINCT,
// ORDER BY, SKIP, LIMIT and WITH's WHERE, in that order.
func (b *binder) bindProjection(p *cypher.Projection, where cypher.Expr, isReturn bool) (stages []stage, out []int, names []string) {
	type item struct {
		expr  cypher.Expr
		alias string
		text  string
	}
	var items []item
	if p.Items.Star {
		// newSlot counts each of the star's items against MaxPlanSlots as
		// it binds them, so the expansion is refused as it passes the cap.
		for _, name := range b.sc.order {
			b.fold.tick()
			items = append(items, item{expr: &cypher.Variable{Name: name}, alias: name, text: name})
		}
		if len(items) == 0 {
			fail(ClassRejected, "Binder exception: RETURN or WITH * is not allowed when there are no variables in scope.")
		}
	}
	for _, it := range p.Items.Items {
		if star := b.starItems(it.Expr); star != nil {
			if !isReturn {
				fail(ClassRejected, "Binder exception: Expression in WITH must be aliased (use AS).")
			}
			for _, pa := range star {
				items = append(items, item{expr: pa})
			}
			continue
		}
		items = append(items, item{expr: it.Expr, alias: it.Alias, text: it.Text})
	}
	aggregating := false
	for _, it := range items {
		if hasAggregate(it.expr) {
			aggregating = true
		}
	}
	old := b.sc
	next := newScope()
	var keys, post []projItem
	var collector *aggCollector
	if aggregating {
		collector = &aggCollector{b: b}
	}
	exprText := map[string]int{} // printed expression -> slot, for ORDER BY
	for _, it := range items {
		var e *cexpr
		if aggregating && hasAggregate(it.expr) {
			b.agg = collector
			e = b.expr(it.expr)
			b.agg = nil
		} else {
			e = b.expr(it.expr)
			b.foldConstant(it.expr, e)
		}
		name := it.alias
		if _, isSub := it.expr.(*cypher.Subquery); isSub && name == "" {
			// The graph engine names an unaliased subquery by its source text.
			name = it.text
		}
		if name == "" {
			if _, isVar := it.expr.(*cypher.Variable); !isVar && !isReturn {
				fail(ClassRejected, "Binder exception: Expression in WITH must be aliased (use AS).")
			}
			name = e.name.String()
		}
		v := &varInfo{name: name, slot: b.newSlot(), k: e.k, elem: e.elem, fields: e.fields}
		if e.v != nil {
			cp := *e.v
			cp.name, cp.slot = name, v.slot
			v = &cp
		}
		next.declare(v)
		out = append(out, v.slot)
		names = append(names, name)
		exprText[cypher.FormatExpr(it.expr)] = v.slot
		if aggregating && !hasAggregate(it.expr) {
			keys = append(keys, projItem{e, v.slot})
		} else {
			post = append(post, projItem{e, v.slot})
		}
	}
	if aggregating {
		stages = append(stages, &aggStage{keys: keys, aggs: collector.aggs, post: post})
	} else {
		stages = append(stages, &projectStage{items: post})
	}
	if p.Distinct {
		stages = append(stages, &distinctStage{slots: out})
	}
	var sorted *sortStage
	var keysOut []sortKey
	if len(p.OrderBy) > 0 {
		// ORDER BY sees the projected names, and the names before the
		// projection when it neither aggregates nor removes duplicates.
		merged := newScope()
		if !aggregating && !p.Distinct {
			for _, n := range old.order {
				merged.declare(old.vars[n])
			}
		}
		for _, n := range next.order {
			merged.declare(next.vars[n])
		}
		b.sc = merged
		keysOut = nil
		if !isReturn && p.Skip == nil && p.Limit == nil {
			fail(ClassRejected, "Binder exception: In WITH clause, ORDER BY must be followed by SKIP or LIMIT.")
		}
		for _, si := range p.OrderBy {
			// An ORDER BY key written as a projected expression reads the
			// projected value, so it binds after DISTINCT or aggregation too
			// (measured: RETURN DISTINCT a.provider ORDER BY a.provider).
			if slot, ok := exprText[cypher.FormatExpr(si.Expr)]; ok && (hasAggregate(si.Expr) || aggregating || p.Distinct) {
				keysOut = append(keysOut, sortKey{e: slotExpr(slot, next), desc: si.Desc})
				continue
			}
			if hasAggregate(si.Expr) {
				fail(ClassRejected, "Binder exception: Order by expression %s is not in the projection list.", cypher.FormatExpr(si.Expr))
			}
			if aggregating || p.Distinct {
				// Inside a key, a projected expression reads its projected
				// value (measured: DISTINCT a.provider ORDER BY lower(a.provider)).
				b.projected = map[string]*cexpr{}
				for text, slot := range exprText {
					b.projected[text] = slotExpr(slot, next)
				}
			}
			keysOut = append(keysOut, sortKey{e: b.expr(si.Expr), desc: si.Desc})
			b.projected = nil
		}
		sorted = &sortStage{keys: keysOut}
		stages = append(stages, sorted)
	}
	for _, k := range keysOut {
		switch k.e.k {
		case tNode, tRel, tRecRel, tList, tStruct:
			// measured: Cannot order by a. Order by NODE is not supported.
			fail(ClassRejected, "Binder exception: Cannot order by %s. Order by %s is not supported.", k.e.name, typeName(k.e))
		}
	}
	b.sc = newScope()
	if p.Skip != nil || p.Limit != nil {
		ls := &limitStage{}
		if p.Skip != nil {
			ls.skip = b.constInt(p.Skip, "SKIP")
		}
		if p.Limit != nil {
			ls.limit = b.constInt(p.Limit, "LIMIT")
		}
		if sorted != nil {
			sorted.top = ls
		}
		stages = append(stages, ls)
	}
	b.sc = next
	if where != nil {
		stages = append(stages, &filterStage{e: b.predicate(where)})
	}
	return stages, out, names
}

// slotExpr reads a projected slot.
func slotExpr(slot int, sc *scope) *cexpr {
	for _, v := range sc.vars {
		if v.slot == slot {
			return varExpr(v)
		}
	}
	return &cexpr{eval: func(_ *runner, row []any) any { return row[slot] }, deps: []int{slot}}
}

// constInt binds SKIP or LIMIT: an expression over literals and parameters.
func (b *binder) constInt(e cypher.Expr, clause string) *cexpr {
	c := b.expr(e)
	if len(c.deps) > 0 {
		fail(ClassRejected, "Binder exception: The number of rows to %s must be a constant.", strings.ToLower(clause))
	}
	if c.k != tInt64 && c.k != tInt32 && c.k != tAny {
		fail(ClassRejected, "Binder exception: The number of rows to %s must be an integer.", strings.ToLower(clause))
	}
	return c
}

// predicate binds a WHERE expression, which must be BOOL. What it builds
// while it is evaluated is released once it has its answer, which holds
// nothing.
func (b *binder) predicate(e cypher.Expr) *cexpr {
	c := b.expr(e)
	requireBool(c)
	b.foldConstant(e, c)
	scoped := *c
	scoped.eval = func(r *runner, row []any) any {
		m := r.mark()
		v := c.eval(r, row)
		r.releaseTo(m)
		return v
	}
	return &scoped
}

// foldConstant evaluates an expression of literals and operators once at
// bind time, for its failure only: The graph engine folds constants as it
// binds them, so 5 % 0 fails before a later item is bound or a row is read
// (measured: RETURN 5 % 0, [1, 'a'] fails with Modulo by zero, not the
// list's refusal). A function call is never folded, so binding runs no
// function: a costly call is evaluated at run time, under the query's
// deadline and memory pool. A fold that outgrows foldBytes is dropped the
// same way.
func (b *binder) foldConstant(x cypher.Expr, e *cexpr) {
	if !isConstant(x) || hasFunctionCall(x) {
		return
	}
	defer func() {
		if rec := recover(); rec != nil {
			if _, dropped := rec.(foldBudget); !dropped {
				panic(rec)
			}
		}
	}()
	m := b.fold.mark()
	defer b.fold.releaseTo(m)
	e.eval(b.fold, nil)
}

// constantValue evaluates a constant the plan needs at bind time (a
// percentile, a recursive filter's constant conjunct), under the compile's
// context and fold pool; one that outgrows the pool fails the query.
func (b *binder) constantValue(e *cexpr) (v any) {
	defer func() {
		if rec := recover(); rec != nil {
			if _, full := rec.(foldBudget); !full {
				panic(rec)
			}
			fail(ClassResourceLimit, bufferFullMessage)
		}
	}()
	m := b.fold.mark()
	defer b.fold.releaseTo(m)
	return e.eval(b.fold, nil)
}

// hasFunctionCall reports whether e calls a function.
func hasFunctionCall(e cypher.Expr) bool {
	found := false
	walkExpr(e, func(x cypher.Expr) bool {
		if _, ok := x.(*cypher.FunctionCall); ok {
			found = true
		}
		return !found
	})
	return found
}

func requireBool(c *cexpr) {
	if c.k != tBool && c.k != tAny {
		fail(ClassRejected, "Binder exception: Expression %s has data type %s but expected BOOL. Implicit cast is not supported.", c.name, c.k)
	}
}

// hasAggregate reports whether e calls an aggregate outside a subquery.
func hasAggregate(e cypher.Expr) bool {
	found := false
	walkExpr(e, func(x cypher.Expr) bool {
		if fc, ok := x.(*cypher.FunctionCall); ok && isAggregate(fc.Name) {
			found = true
		}
		switch x.(type) {
		case *cypher.Subquery, *cypher.PatternExpr, *cypher.PatternComprehension, *cypher.Lambda:
			return false
		}
		return !found
	})
	return found
}

// walkExpr visits e and its sub-expressions while visit returns true.
func walkExpr(e cypher.Expr, visit func(cypher.Expr) bool) {
	if e == nil || !visit(e) {
		return
	}
	switch x := e.(type) {
	case *cypher.PropertyAccess:
		walkExpr(x.Subject, visit)
	case *cypher.ListLit:
		for _, it := range x.Items {
			walkExpr(it, visit)
		}
	case *cypher.MapLit:
		for _, en := range x.Entries {
			walkExpr(en.Value, visit)
		}
	case *cypher.Unary:
		walkExpr(x.Operand, visit)
	case *cypher.Binary:
		walkExpr(x.Left, visit)
		walkExpr(x.Right, visit)
	case *cypher.IsNull:
		walkExpr(x.Operand, visit)
	case *cypher.Index:
		walkExpr(x.Subject, visit)
		walkExpr(x.Index, visit)
	case *cypher.Slice:
		walkExpr(x.Subject, visit)
		walkExpr(x.From, visit)
		walkExpr(x.To, visit)
	case *cypher.FunctionCall:
		for _, a := range x.Args {
			walkExpr(a, visit)
		}
	case *cypher.Cast:
		walkExpr(x.Expr, visit)
	case *cypher.Case:
		walkExpr(x.Subject, visit)
		for _, w := range x.Whens {
			walkExpr(w.When, visit)
			walkExpr(w.Then, visit)
		}
		walkExpr(x.Else, visit)
	case *cypher.Quantifier:
		walkExpr(x.List, visit)
		walkExpr(x.Where, visit)
	case *cypher.ListComprehension:
		walkExpr(x.List, visit)
		walkExpr(x.Where, visit)
		walkExpr(x.Map, visit)
	case *cypher.LabelCheck:
		walkExpr(x.Subject, visit)
	case *cypher.Lambda:
		walkExpr(x.Body, visit)
	case *cypher.NamedArg:
		walkExpr(x.Value, visit)
	case *cypher.PatternExpr:
		walkPattern(x.Element, visit)
	case *cypher.PatternComprehension:
		walkPattern(x.Element, visit)
		walkExpr(x.Where, visit)
		walkExpr(x.Map, visit)
	case *cypher.Subquery:
		for _, pp := range x.Pattern {
			walkPattern(pp.Element, visit)
		}
		walkExpr(x.Where, visit)
	}
}

// walkPattern is walkExpr over every expression a pattern holds: property
// values and a recursive filter's predicate and projections.
func walkPattern(el *cypher.PatternElement, visit func(cypher.Expr) bool) {
	for _, n := range el.Nodes {
		for _, p := range n.Properties {
			walkExpr(p.Value, visit)
		}
	}
	for _, r := range el.Rels {
		for _, p := range r.Properties {
			walkExpr(p.Value, visit)
		}
		if r.Recursive == nil || r.Recursive.Filter == nil {
			continue
		}
		f := r.Recursive.Filter
		walkExpr(f.Where, visit)
		for _, items := range []*cypher.ProjectionItems{f.RelProjection, f.NodeProjection} {
			if items == nil {
				continue
			}
			for _, it := range items.Items {
				walkExpr(it.Expr, visit)
			}
		}
	}
}
