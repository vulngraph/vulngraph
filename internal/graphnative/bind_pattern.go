package graphnative

import (
	"slices"
	"sort"
	"sync"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

// nodePos is one node of a pattern chain.
type nodePos struct {
	v     *varInfo
	inSet []bool // by catalog node table
}

// relPos is one relationship of a pattern chain.
type relPos struct {
	v     *varInfo
	walk  []int  // the backed rel tables it traverses
	inSet []bool // by catalog rel table
	dir   cypher.Direction
	rec   *recSpec // nil for a single hop
	// valued is set when a variable-length rel's value is read: it is
	// named, or its part binds a path. Otherwise no value is built.
	valued bool
	// setWalk matches a plain variable-length rel as its set of endpoints
	// (reach.go): its walks are unread and nothing downstream counts rows.
	setWalk bool
}

// recSpec is a variable-length relationship's semantics and bounds.
type recSpec struct {
	kind     cypher.RecursiveKind
	min, max int
	filter   *recFilter // nil without a recursive filter
	// joined marks the node tables the rel's tables join: a zero-length
	// walk starts only from one of them (measured: the _SchemaMeta node,
	// in no rel table, has no zero-length walk).
	joined []bool
}

// idAnchor is an id equality (or IN) on a node, usable to look the node up
// instead of scanning its tables.
type idAnchor struct {
	e  *cexpr
	in bool
}

// step binds one more element of a part: the anchor node (rel -1), or a
// rel and the node at its far end.
type step struct {
	rel      int
	from, to int
	reverse  bool // walking the chain right to left
	leaf     bool // no later step starts from this step's far node
	toBound  bool // the far node's slot is already bound: check, don't bind
	relBound bool
	checks   []int // conjuncts that become decidable after this step
}

// order is the step sequence for one anchor choice. live is set when the
// stage matches under set semantics (dedupe.go): by step, the slots whose
// values decide everything from that step on.
type order struct {
	steps []step
	live  [][]int
}

// lazyOrder is an order built the first time a run anchors there: building
// every anchor's order at compile time is quadratic in the pattern's length.
type lazyOrder struct {
	once sync.Once
	o    order
}

// partPlan is one comma-separated pattern part.
type partPlan struct {
	nodes    []*nodePos
	rels     []*relPos
	path     *varInfo // nil when the part binds no path variable
	anchors  map[int]idAnchor
	preBound []bool      // node positions bound before the part runs
	orders   []lazyOrder // by anchor node position; read them with order
	// anchorChecks are, by node position, the conjuncts an order anchored
	// there checks at its first step, known without building the order.
	anchorChecks [][]int
	unread       []bool // by node position: anonymous or never read
	relRead      []bool // by rel position: named and read
	// ix is the part's position in its clause, and conj the clause's
	// conjuncts placed in it: what its orders are built from.
	ix    int
	conj  []int
	stage *matchStage
}

// matchStage is MATCH or OPTIONAL MATCH.
type matchStage struct {
	optional bool
	// dedupe is set when nothing after the stage counts its rows
	// (dedupe.go): a partial match equal to an earlier one on every slot
	// still to be read is skipped.
	dedupe   bool
	parts    []*partPlan
	conj     []*cexpr
	pre      []int // conjuncts decidable before any part runs
	newSlots []int
	// partOf is the part that first binds each new slot; outer are the
	// slots bound before the clause.
	partOf map[int]int
	outer  map[int]bool
}

// earlier reports whether slot is bound before part pi runs.
func (ms *matchStage) earlier(pi, slot int) bool {
	p, local := ms.partOf[slot]
	return ms.outer[slot] || (local && p < pi)
}

// bindMatch binds a MATCH clause. It also binds EXISTS/COUNT subqueries and
// pattern predicates, with sub set: their variables stay out of the scope
// that follows.
func (b *binder) bindMatch(m *cypher.Match) stage {
	return b.bindPatternMatch(m.Pattern, m.Where, m.Hint, m.Optional)
}

func (b *binder) bindPatternMatch(parts []*cypher.PatternPart, where cypher.Expr, hint *cypher.JoinNode, optional bool) *matchStage {
	ms := &matchStage{optional: optional, dedupe: b.setSemantics && !optional, partOf: map[int]int{}, outer: map[int]bool{}}
	for _, v := range b.sc.vars {
		ms.outer[v.slot] = true
	}
	var anchorsAST []anchorAST
	for pi, pp := range parts {
		plan := b.bindPart(pp, ms, &anchorsAST, pi)
		for _, np := range plan.nodes {
			if _, ok := ms.partOf[np.v.slot]; !ok && !ms.outer[np.v.slot] {
				ms.partOf[np.v.slot] = pi
			}
		}
		for _, rp := range plan.rels {
			if _, ok := ms.partOf[rp.v.slot]; !ok && !ms.outer[rp.v.slot] {
				ms.partOf[rp.v.slot] = pi
			}
		}
		if plan.path != nil {
			ms.partOf[plan.path.slot] = pi
		}
		ms.parts = append(ms.parts, plan)
	}
	if hint != nil {
		b.checkHint(hint, parts)
	}
	if where != nil {
		for _, c := range splitAnd(where) {
			b.fold.tick()
			if a, ok := idAnchorAST(c); ok {
				anchorsAST = append(anchorsAST, a)
			}
			ms.conj = append(ms.conj, b.predicate(c))
		}
	}
	for s := range ms.partOf {
		ms.newSlots = append(ms.newSlots, s)
	}
	sort.Ints(ms.newSlots)

	// Anchors: an id comparison whose other side is known before the part.
	boundBefore := func(pi int, deps []int) bool {
		for _, d := range deps {
			if p, local := ms.partOf[d]; local && p >= pi {
				return false
			}
		}
		return true
	}
	for _, a := range anchorsAST {
		b.fold.tick()
		v, ok := b.sc.vars[a.variable]
		if a.v != nil {
			v, ok = a.v, true
		}
		if !ok {
			continue
		}
		pi, local := ms.partOf[v.slot]
		if !local {
			continue
		}
		e := b.expr(a.x)
		if !boundBefore(pi, e.deps) {
			continue
		}
		plan := ms.parts[pi]
		for i, np := range plan.nodes {
			if np.v.slot == v.slot {
				if _, dup := plan.anchors[i]; !dup {
					plan.anchors[i] = idAnchor{e: e, in: a.in}
				}
			}
		}
	}

	// Place each conjunct in the part that binds the last of its variables.
	for ci, c := range ms.conj {
		b.fold.tick()
		pi := -1
		for _, d := range c.deps {
			if p, ok := ms.partOf[d]; ok && p > pi {
				pi = p
			}
		}
		if pi < 0 {
			ms.pre = append(ms.pre, ci)
			continue
		}
		ms.parts[pi].conj = append(ms.parts[pi].conj, ci)
	}
	for pi, plan := range ms.parts {
		b.fold.tick()
		plan.ix, plan.stage = pi, ms
		plan.preBound = make([]bool, len(plan.nodes))
		for i, np := range plan.nodes {
			plan.preBound[i] = ms.earlier(pi, np.v.slot)
		}
		plan.orders = make([]lazyOrder, len(plan.nodes))
		plan.anchorChecks = anchorChecks(plan)
	}
	return ms
}

// pending is the part's own slots among a conjunct's dependencies: those
// an order binds.
func (p *partPlan) pending(ci int) []int {
	var out []int
	for _, d := range p.stage.conj[ci].deps {
		if part, local := p.stage.partOf[d]; local && part == p.ix {
			out = append(out, d)
		}
	}
	return out
}

// anchorChecks finds, for every node position at once, the conjuncts an
// order anchored there places at its first step (buildOrder): those whose
// pending slots are that node's alone, and the path's when the part has no
// rels, its one step binding the path too.
func anchorChecks(p *partPlan) [][]int {
	out := make([][]int, len(p.nodes))
	bySlot := map[int][]int{}
	for i, np := range p.nodes {
		bySlot[np.v.slot] = append(bySlot[np.v.slot], i)
	}
	for _, ci := range p.conj {
		slot, single := -1, true
		for _, d := range p.pending(ci) {
			switch {
			case p.path != nil && d == p.path.slot && len(p.rels) == 0:
			case slot < 0 || d == slot:
				slot = d
			default:
				single = false
			}
		}
		if !single {
			continue
		}
		positions := bySlot[slot]
		if slot < 0 {
			positions = []int{0} // a lone path node: its only position
		}
		for _, i := range positions {
			out[i] = append(out[i], ci)
		}
	}
	return out
}

// order is the steps for anchoring the part at node a, built on first use.
func (p *partPlan) order(a int) *order {
	lo := &p.orders[a]
	lo.once.Do(func() { lo.o = buildOrder(p, a) })
	return &lo.o
}

// buildOrder lays out the steps for anchoring the part at node a: the
// anchor, the chain to its right, then the chain to its left. Each of the
// part's conjuncts is checked at the first step that binds all its pending
// slots. It is linear in the part's length and conjuncts.
func buildOrder(p *partPlan, a int) order {
	// stepOf is the step that first binds each of the part's slots.
	stepOf := map[int]int{p.nodes[a].v.slot: 0}
	bound := func(slot int) bool {
		_, seen := stepOf[slot]
		return seen || p.stage.earlier(p.ix, slot)
	}
	steps := make([]step, 0, len(p.rels)+1)
	steps = append(steps, step{rel: -1, to: a})
	add := func(st step) {
		node, rel := p.nodes[st.to].v.slot, p.rels[st.rel].v.slot
		st.toBound, st.relBound = bound(node), bound(rel)
		for _, s := range []int{node, rel} {
			if _, seen := stepOf[s]; !seen {
				stepOf[s] = len(steps)
			}
		}
		steps = append(steps, st)
	}
	right := func() {
		for i := a; i < len(p.rels); i++ {
			add(step{rel: i, from: i, to: i + 1, leaf: i == len(p.rels)-1})
		}
	}
	left := func() {
		for i := a - 1; i >= 0; i-- {
			add(step{rel: i, from: i + 1, to: i, reverse: true, leaf: i == 0})
		}
	}
	// Deduplicated, a chain is cheapest with its walks last: the states
	// before a walk collapse first, and each is walked once (dedupe.go).
	if p.stage.dedupe && p.path == nil && hasWalk(p.rels[a:]) && !hasWalk(p.rels[:a]) {
		left()
		right()
	} else {
		right()
		left()
	}
	if p.path != nil {
		stepOf[p.path.slot] = len(steps) - 1
	}
	for _, ci := range p.conj {
		k, ready := 0, true
		for _, d := range p.pending(ci) {
			at, seen := stepOf[d]
			if !seen {
				ready = false
				break
			}
			k = max(k, at)
		}
		if ready {
			steps[k].checks = append(steps[k].checks, ci)
		}
	}
	o := order{steps: steps}
	if p.stage.dedupe && p.path == nil {
		o.live = liveSlots(p, steps)
	}
	return o
}

// hasWalk reports whether any of rels is variable-length.
func hasWalk(rels []*relPos) bool {
	for _, rp := range rels {
		if rp.rec != nil {
			return true
		}
	}
	return false
}

// anchorAST is an id predicate found in the pattern or WHERE.
type anchorAST struct {
	variable string
	v        *varInfo // set for an inline map on an anonymous node
	x        cypher.Expr
	in       bool
}

func splitAnd(e cypher.Expr) []cypher.Expr {
	if bx, ok := e.(*cypher.Binary); ok && bx.Op == cypher.OpAnd {
		return append(splitAnd(bx.Left), splitAnd(bx.Right)...)
	}
	return []cypher.Expr{e}
}

// idAnchorAST recognises v.id = x, x = v.id and v.id IN x.
func idAnchorAST(e cypher.Expr) (anchorAST, bool) {
	bx, ok := e.(*cypher.Binary)
	if !ok || (bx.Op != cypher.OpEq && bx.Op != cypher.OpIn) {
		return anchorAST{}, false
	}
	isID := func(x cypher.Expr) (string, bool) {
		pa, ok := x.(*cypher.PropertyAccess)
		if !ok || pa.Key != "id" {
			return "", false
		}
		v, ok := pa.Subject.(*cypher.Variable)
		if !ok {
			return "", false
		}
		return v.Name, true
	}
	if name, ok := isID(bx.Left); ok {
		return anchorAST{variable: name, x: bx.Right, in: bx.Op == cypher.OpIn}, true
	}
	if name, ok := isID(bx.Right); ok && bx.Op == cypher.OpEq {
		return anchorAST{variable: name, x: bx.Left}, true
	}
	return anchorAST{}, false
}

// bindPart binds one pattern part, adding its inline property maps to the
// clause's conjuncts.
func (b *binder) bindPart(pp *cypher.PatternPart, ms *matchStage, anchors *[]anchorAST, _ int) *partPlan {
	if pp.Shortest != cypher.PathPlain {
		b.rejectPathFunction(pp)
	}
	el := pp.Element
	plan := &partPlan{anchors: map[int]idAnchor{}}
	for _, np := range el.Nodes {
		b.fold.tick()
		plan.unread = append(plan.unread, b.unread(np.Variable) && np.Properties == nil)
		v := b.bindNodeVar(np)
		pos := &nodePos{v: v, inSet: tableSet(len(b.cat.nodes), v.tables)}
		plan.nodes = append(plan.nodes, pos)
		b.inlineProps(np.Properties, v, ms, anchors)
	}
	var recNames []string
	fixed := 0
	for i, rp := range el.Rels {
		b.fold.tick()
		pos := b.bindRelVar(rp)
		pos.valued = rp.Variable != "" || pp.Variable != ""
		plan.relRead = append(plan.relRead, !b.unread(rp.Variable) || rp.Properties != nil)
		pos.setWalk = b.setSemantics && pp.Variable == "" && b.unread(rp.Variable) &&
			pos.rec != nil && pos.rec.kind == cypher.RecursiveWalk
		left, right := el.Nodes[i].Variable, el.Nodes[i+1].Variable
		if rp.Direction == cypher.DirectionIn {
			left, right = right, left
		}
		pos.v.ends = [2]string{left, right}
		plan.rels = append(plan.rels, pos)
		if pos.rec != nil {
			recNames = append(recNames, rp.Variable)
		} else {
			fixed++
		}
		b.inlineProps(rp.Properties, pos.v, ms, nil)
	}
	if pp.Variable != "" {
		if _, taken := b.sc.vars[pp.Variable]; taken {
			fail(ClassRejected, "Binder exception: Variable %s already exists.", pp.Variable)
		}
		// A path renders every node with the union of its node positions'
		// tables, and every rel with its rel positions' (measured: in
		// p = (a:Asset)-[:HasRole]->(b:IamRole), a carries trust_entry).
		var nodeTables, relTables []int
		for _, np := range plan.nodes {
			nodeTables = unionTables(nodeTables, np.v.tables)
		}
		for _, rp := range plan.rels {
			relTables = unionTables(relTables, rp.v.tables)
			if rp.rec != nil {
				nodeTables = unionTables(nodeTables, b.sets.list[rp.v.midSet].tables)
			}
		}
		plan.path = &varInfo{name: pp.Variable, slot: b.newSlot(), k: tRecRel, recLen: lengthName(fixed, recNames), fixed: fixed,
			set: b.sets.intern(b.cat, false, relTables), midSet: b.sets.intern(b.cat, true, nodeTables)}
		b.sc.declare(plan.path)
	}
	return plan
}

func unionTables(a, b []int) []int {
	out := slices.Clone(a)
	for _, t := range b {
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	sort.Ints(out)
	return out
}

func tableSet(n int, tables []int) []bool {
	s := make([]bool, n)
	for _, t := range tables {
		s[t] = true
	}
	return s
}

func (b *binder) nodeTables(labels []string) []int {
	if len(labels) == 0 {
		return allTables(b.cat, true)
	}
	var out []int
	for _, l := range labels {
		ix, ok := b.cat.nodeByIx[l]
		if !ok {
			if _, isRel := b.cat.relByIx[l]; isRel {
				fail(ClassRejected, "Binder exception: %s is not of type NODE.", l)
			}
			fail(ClassRejected, "Binder exception: Table %s does not exist.", l)
		}
		if !slices.Contains(out, ix) {
			out = append(out, ix)
		}
	}
	sort.Ints(out)
	return out
}

func (b *binder) bindNodeVar(np *cypher.NodePattern) *varInfo {
	tables := b.nodeTables(np.Labels)
	if np.Variable != "" {
		if v, ok := b.sc.vars[np.Variable]; ok {
			if v.k != tNode {
				fail(ClassRejected, "Binder exception: %s has data type %s. NODE was expected.", np.Variable, v.k)
			}
			if len(np.Labels) > 0 && !sameTables(v.tables, tables) {
				// The graph engine fails a variable re-bound with other labels at
				// run time, as an engine error (measured: MATCH (a:Asset)
				// MATCH (a:IamRole) gives unordered_map::at).
				fail(ClassRuntime, "unordered_map::at: key not found")
			}
			return v
		}
	}
	v := &varInfo{name: np.Variable, slot: b.newSlot(), k: tNode, tables: tables, set: b.sets.intern(b.cat, true, tables)}
	if np.Variable != "" {
		b.sc.declare(v)
	}
	return v
}

func sameTables(a, b []int) bool { return slices.Equal(a, b) }

func (b *binder) relTables(types []string) []int {
	if len(types) == 0 {
		return allTables(b.cat, false)
	}
	var out []int
	for _, t := range types {
		ix, ok := b.cat.relByIx[t]
		if !ok {
			if _, isNode := b.cat.nodeByIx[t]; isNode {
				fail(ClassRejected, "Binder exception: %s is not of type REL.", t)
			}
			fail(ClassRejected, "Binder exception: Table %s does not exist.", t)
		}
		if !slices.Contains(out, ix) {
			out = append(out, ix)
		}
	}
	sort.Ints(out)
	return out
}

func (b *binder) bindRelVar(rp *cypher.RelPattern) *relPos {
	tables := b.relTables(rp.Types)
	pos := &relPos{dir: rp.Direction, inSet: tableSet(len(b.cat.rels), tables)}
	for _, t := range tables {
		if b.cat.rels[t].backed {
			pos.walk = append(pos.walk, t)
		}
	}
	if rp.Recursive != nil {
		pos.rec = b.recursive(rp)
	}
	if rp.Variable != "" {
		if v, ok := b.sc.vars[rp.Variable]; ok {
			if v.k != tRel || pos.rec != nil {
				fail(ClassRejected, "Binder exception: Bind relationship %s to relationship with same name is not supported.", rp.Variable)
			}
			pos.v = v
			return pos
		}
	}
	v := &varInfo{name: rp.Variable, slot: b.newSlot(), k: tRel, tables: tables, set: b.sets.intern(b.cat, false, tables)}
	if pos.rec != nil {
		v.k = tRecRel
		v.recLen = rp.Variable + "._LENGTH"
		var mids []int
		for _, t := range tables {
			for _, n := range []int{b.cat.rels[t].from, b.cat.rels[t].to} {
				if !slices.Contains(mids, n) {
					mids = append(mids, n)
				}
			}
		}
		sort.Ints(mids)
		v.midSet = b.sets.intern(b.cat, true, mids)
		pos.rec.joined = tableSet(len(b.cat.nodes), mids)
		if f := rp.Recursive.Filter; f != nil {
			pos.rec.filter = b.bindRecFilter(f, v, tables, mids)
		}
	}
	if rp.Variable != "" {
		b.sc.declare(v)
	}
	pos.v = v
	return pos
}

func (b *binder) recursive(rp *cypher.RelPattern) *recSpec {
	rec := rp.Recursive
	switch rec.Kind {
	case cypher.RecursiveWShortest, cypher.RecursiveAllWShortest:
		b.rejectWeight(rp, rec.WeightProperty)
	}
	spec := &recSpec{kind: rec.Kind, min: 1, max: b.opts.MaxPathDepth}
	if rec.Min != nil {
		spec.min = int(*rec.Min)
	}
	if rec.Max != nil {
		if *rec.Max > int64(b.opts.MaxPathDepth) {
			fail(ClassRejected, "Binder exception: Upper bound of rel %s exceeds maximum: %d.", rp.Variable, b.opts.MaxPathDepth)
		}
		spec.max = int(*rec.Max)
	}
	if spec.min < 0 || spec.min > spec.max {
		fail(ClassRejected, "Binder exception: Lower bound of rel %s is greater than upperBound.", rp.Variable)
	}
	if (rec.Kind == cypher.RecursiveShortest || rec.Kind == cypher.RecursiveAllShortest) && spec.min != 1 {
		fail(ClassRejected, "Binder exception: Lower bound of shortest/all_shortest path must be 1.")
	}
	return spec
}

// inlineProps turns {k: v} into conjuncts, noting an id equality as an
// anchor.
func (b *binder) inlineProps(entries []*cypher.MapEntry, v *varInfo, ms *matchStage, anchors *[]anchorAST) {
	for _, en := range entries {
		val := b.expr(en.Value)
		prop := b.propertyOf(varExpr(v), en.Key)
		ms.conj = append(ms.conj, comparison(cypher.OpEq, prop, val))
		if anchors != nil && en.Key == "id" {
			*anchors = append(*anchors, anchorAST{v: v, x: en.Value})
		}
	}
}

// propertyOf is s.key for a bound subject.
func (b *binder) propertyOf(s *cexpr, key string) *cexpr {
	saved := b.sc
	tmp := newScope()
	name := s.v.name
	if name == "" {
		name = "_anonymous"
	}
	vi := &varInfo{name: name, slot: s.v.slot, k: s.v.k, tables: s.v.tables, set: s.v.set}
	tmp.declare(vi)
	b.sc = tmp
	defer func() { b.sc = saved }()
	return b.property(&cypher.PropertyAccess{Subject: &cypher.Variable{Name: name}, Key: key})
}
