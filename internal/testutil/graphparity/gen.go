package graphparity

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// Generator produces seeded, schema-aware, read-only Cypher over the subset
// both engines support (ADR 101's "Vulngraph Cypher"). The same seed and
// values give the same queries.
//
// It leaves out what the native engine does not support yet and the gaps
// work tracks separately: weighted shortest paths, shortestPath(), recursive
// filters, n.*, lambdas, date functions and join hints.
type Generator struct {
	rng    *rand.Rand
	values map[string][]string
	labels []label
	rels   []graphschema.Rel
	n      int // variables named so far in the current query
}

type label struct {
	name  string
	props []graphschema.Prop
}

// Query is one generated query: its text, its $parameters (nil when it has
// none; a query with parameters runs on the trusted lane, which binds them),
// and the parts it was built from, which Shrink removes one at a time.
type Query struct {
	Text   string
	Params map[string]any
	p      parts
}

// parts is a query before rendering. Every optional part can be dropped and
// the rest still renders; a dropped part that leaves a variable unbound makes
// both engines reject, which Shrink's caller sees as the divergence gone.
type parts struct {
	unwind   string   // a leading UNWIND … clause
	path     string   // path variable bound to the main pattern
	hops     []string // main pattern: hops[0] is the start node, then rel+node pairs
	where    []string // WHERE conjuncts on the main MATCH
	optional []string // OPTIONAL MATCH clauses, whole
	with     string   // a WITH clause, whole
	distinct bool
	ret      []string
	order    []string
	skip     int // -1 when absent
	limit    int // -1 when absent
	params   map[string]any
}

func (p parts) render() string {
	var b strings.Builder
	if p.unwind != "" {
		b.WriteString(p.unwind + " ")
	}
	if len(p.hops) > 0 {
		b.WriteString("MATCH ")
		if p.path != "" {
			b.WriteString(p.path + " = ")
		}
		b.WriteString(strings.Join(p.hops, ""))
	}
	if len(p.where) > 0 {
		b.WriteString(" WHERE " + strings.Join(p.where, " AND "))
	}
	for _, o := range p.optional {
		b.WriteString(" " + o)
	}
	if p.with != "" {
		b.WriteString(" " + p.with)
	}
	if b.Len() > 0 {
		b.WriteString(" ")
	}
	b.WriteString("RETURN ")
	if p.distinct {
		b.WriteString("DISTINCT ")
	}
	b.WriteString(strings.Join(p.ret, ", "))
	if len(p.order) > 0 {
		b.WriteString(" ORDER BY " + strings.Join(p.order, ", "))
	}
	if p.skip >= 0 {
		b.WriteString(" SKIP " + strconv.Itoa(p.skip))
	}
	if p.limit >= 0 {
		b.WriteString(" LIMIT " + strconv.Itoa(p.limit))
	}
	return b.String()
}

// query renders p, binding only the parameters the text still uses.
func (p parts) query() Query {
	text := p.render()
	var params map[string]any
	for name, v := range p.params {
		if strings.Contains(text, "$"+name+" ") || strings.Contains(text, "$"+name+",") ||
			strings.Contains(text, "$"+name+"]") || strings.Contains(text, "$"+name+")") || strings.HasSuffix(text, "$"+name) {
			if params == nil {
				params = map[string]any{}
			}
			params[name] = v
		}
	}
	return Query{Text: text, Params: params, p: p}
}

// NewGenerator returns a generator seeded with seed. values are sample
// string values per property name ("id", "name", "type", …) drawn from the
// graph the queries will run on, so filters match something; a property with
// none uses its registry enum or a fixed fallback.
func NewGenerator(seed uint64, values map[string][]string) *Generator {
	g := &Generator{rng: rand.New(rand.NewPCG(seed, seed^0xa0761d6478bd642f)), values: values, rels: graphschema.LoadedRels()}
	for _, name := range graphschema.QueryableNodeLabels() {
		l, _ := graphschema.NodeLabelByName(name)
		g.labels = append(g.labels, label{name: name, props: l.Props})
	}
	return g
}

// Next returns the next query.
func (g *Generator) Next() Query {
	g.n = 0
	p := parts{skip: -1, limit: -1, params: map[string]any{}}
	switch r := g.rng.IntN(100); {
	case r < 8:
		g.shortest(&p)
	case r < 14:
		g.unwindSeed(&p)
	case r < 20:
		g.expressions(&p)
	default:
		g.chainQuery(&p)
	}
	return p.query()
}

// binding is a variable the pattern bound.
type binding struct {
	name  string
	label string           // "" when unknown or several
	rel   *graphschema.Rel // a single-typed rel: its table
	isRel bool
	list  bool // a variable-length rel: a list of rels
}

func (g *Generator) varName(prefix string) string {
	g.n++
	return fmt.Sprintf("%s%d", prefix, g.n)
}

func (g *Generator) pick(n int) int { return g.rng.IntN(n) }
func (g *Generator) chance(pct int) bool {
	return g.rng.IntN(100) < pct
}

func (g *Generator) labelByName(name string) label {
	for _, l := range g.labels {
		if l.name == name {
			return l
		}
	}
	return label{name: name}
}

// propsOf are the properties a query may read on b: its label's, or the id
// every node has.
func (g *Generator) propsOf(b binding) []graphschema.Prop {
	if b.rel != nil {
		return b.rel.Props
	}
	if b.label == "" {
		return []graphschema.Prop{{Name: "id", Type: graphschema.PropString}}
	}
	return g.labelByName(b.label).props
}

// literal is a literal of p's type that is likely to match.
func (g *Generator) literal(p graphschema.Prop) string {
	text, _ := g.literalValue(p)
	return text
}

// literalValue is literal with the Go value a parameter binds for it.
func (g *Generator) literalValue(p graphschema.Prop) (string, any) {
	switch p.Type {
	case graphschema.PropFlag:
		n := g.pick(2)
		return strconv.Itoa(n), int64(n)
	case graphschema.PropInt:
		if len(p.Values) > 0 {
			v := p.Values[g.pick(len(p.Values))]
			n, _ := strconv.ParseInt(v, 10, 64)
			return v, n
		}
		n := []int{0, 1, 10, 30, 50, 61, 81, 100}[g.pick(8)]
		return strconv.Itoa(n), int64(n)
	case graphschema.PropFloat:
		i := g.pick(4)
		return []string{"0.0", "0.25", "0.5", "1.0"}[i], []float64{0, 0.25, 0.5, 1}[i]
	}
	s := g.stringValue(p)
	return quote(s), s
}

func (g *Generator) stringValue(p graphschema.Prop) string {
	if len(p.Values) > 0 && g.chance(80) {
		return p.Values[g.pick(len(p.Values))]
	}
	if vs := g.values[p.Name]; len(vs) > 0 && g.chance(85) {
		return vs[g.pick(len(vs))]
	}
	return []string{"", "aws", "high", "x"}[g.pick(4)]
}

func quote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// node renders a node pattern for a node of label l ("" unlabelled).
func (g *Generator) node(v, l string, written bool) string {
	var b strings.Builder
	b.WriteString("(" + v)
	if written && l != "" {
		b.WriteString(":" + graphschema.CypherLabel(l))
		if g.chance(8) {
			other := g.labels[g.pick(len(g.labels))].name
			if other != l {
				b.WriteString("|" + graphschema.CypherLabel(other))
			}
		}
	}
	if l != "" && g.chance(15) {
		props := g.labelByName(l).props
		p := props[g.pick(len(props))]
		b.WriteString(" {" + p.Name + ": " + g.literal(p) + "}")
	}
	b.WriteString(")")
	return b.String()
}

// adjacent are the loaded rels that touch label l (every rel when l is ""),
// with whether l is the rel's source.
func (g *Generator) adjacent(l string) (rels []graphschema.Rel, fromSide []bool) {
	for _, r := range g.rels {
		if l == "" || r.From == l {
			rels, fromSide = append(rels, r), append(fromSide, true)
		}
		if l != "" && r.To == l {
			rels, fromSide = append(rels, r), append(fromSide, false)
		}
	}
	return rels, fromSide
}

// hop extends a pattern from a node of label cur. It returns the rel and
// node text, the next node's label ("" when unknown), and the bindings.
func (g *Generator) hop(cur string, allowVarLen bool) (string, string, []binding) {
	rels, fromSide := g.adjacent(cur)
	if len(rels) == 0 {
		rels, fromSide = g.adjacent("")
	}
	i := g.pick(len(rels))
	rel, out := rels[i], fromSide[i]
	next := rel.To
	if !out {
		next = rel.From
	}
	var binds []binding
	rv := ""
	if g.chance(50) {
		rv = g.varName("r")
	}
	types := ":" + rel.Name
	switch r := g.pick(100); {
	case r < 10:
		types, next = "", ""
	case r < 18:
		for _, o := range g.rels {
			if o.Name != rel.Name && o.From == rel.From && o.To == rel.To {
				types += "|" + o.Name
				break
			}
		}
	}
	varLen := ""
	if allowVarLen && g.chance(12) {
		lo := 1 + g.pick(2)
		varLen = fmt.Sprintf("*%d..%d", lo, lo+g.pick(3))
		next = ""
	}
	inner := rv + types + varLen
	if rv != "" && varLen == "" && types == ":"+rel.Name && len(rel.Props) > 0 && g.chance(10) {
		p := rel.Props[g.pick(len(rel.Props))]
		inner += " {" + p.Name + ": " + g.literal(p) + "}"
	}
	if rv != "" {
		b := binding{name: rv, isRel: true, list: varLen != ""}
		if types == ":"+rel.Name && varLen == "" {
			b.rel = &rel
		}
		binds = append(binds, b)
	}
	var text string
	switch d := g.pick(100); {
	case d < 15:
		text = "-[" + inner + "]-"
		if types != "" && rel.From != rel.To {
			next = ""
		}
	case out:
		text = "-[" + inner + "]->"
	default:
		text = "<-[" + inner + "]-"
	}
	nv := g.varName("n")
	text += g.node(nv, next, next != "" && g.chance(70))
	binds = append(binds, binding{name: nv, label: next})
	return text, next, binds
}

func (g *Generator) chainQuery(p *parts) {
	start := g.labels[g.pick(len(g.labels))].name
	if g.chance(8) {
		start = ""
	}
	v := g.varName("a")
	p.hops = []string{g.node(v, start, start != "")}
	binds := []binding{{name: v, label: start}}
	cur := start
	for range g.pick(4) {
		text, next, bs := g.hop(cur, true)
		p.hops = append(p.hops, text)
		binds = append(binds, bs...)
		cur = next
	}
	if len(p.hops) > 1 && g.chance(10) {
		p.path = "p"
	}
	for range g.pick(3) {
		p.where = append(p.where, g.predicate(binds, p, 0))
	}
	if g.chance(15) {
		from := g.nodeBindings(binds)
		b := from[g.pick(len(from))]
		text, next, bs := g.hop(b.label, false)
		p.optional = append(p.optional, "OPTIONAL MATCH ("+b.name+")"+text)
		binds = append(binds, bs...)
		_ = next
	}
	switch r := g.pick(100); {
	case r < 45:
		g.plainReturn(p, binds)
	case r < 70:
		g.aggregateReturn(p, binds)
	case r < 85:
		g.withAggregate(p, binds)
	case r < 92:
		g.withOrderedCollect(p, binds)
	default:
		g.unwindCollect(p, binds)
	}
}

func (g *Generator) nodeBindings(binds []binding) []binding {
	var out []binding
	for _, b := range binds {
		if !b.isRel {
			out = append(out, b)
		}
	}
	return out
}

// propBindings are the single bindings whose properties can be read.
func (g *Generator) propBindings(binds []binding) []binding {
	var out []binding
	for _, b := range binds {
		if !b.list && (!b.isRel || b.rel != nil) {
			out = append(out, b)
		}
	}
	return out
}

func (g *Generator) predicate(binds []binding, p *parts, depth int) string {
	if depth < 2 {
		switch r := g.pick(100); {
		case r < 8:
			return "NOT (" + g.predicate(binds, p, depth+1) + ")"
		case r < 16:
			return "(" + g.predicate(binds, p, depth+1) + " OR " + g.predicate(binds, p, depth+1) + ")"
		case r < 24:
			nodes := g.nodeBindings(binds)
			b := nodes[g.pick(len(nodes))]
			rels, fromSide := g.adjacent(b.label)
			i := g.pick(len(rels))
			pat := "(" + b.name + ")-[:" + rels[i].Name + "]->()"
			if !fromSide[i] {
				pat = "(" + b.name + ")<-[:" + rels[i].Name + "]-()"
			}
			if g.chance(50) {
				return "NOT " + pat
			}
			return pat
		}
	}
	bs := g.propBindings(binds)
	b := bs[g.pick(len(bs))]
	props := g.propsOf(b)
	if len(props) == 0 {
		return b.name + " IS NOT NULL"
	}
	pr := props[g.pick(len(props))]
	x := b.name + "." + pr.Name
	lit, val := g.literalValue(pr)
	if g.chance(10) {
		name := fmt.Sprintf("p%d", len(p.params))
		p.params[name] = val
		lit = "$" + name
	}
	switch r := g.pick(100); {
	case r < 10:
		return x + " IS NULL"
	case r < 18:
		return x + " IS NOT NULL"
	case r < 32:
		return x + " IN [" + lit + ", " + g.literal(pr) + "]"
	case r < 44 && pr.Type == graphschema.PropString && !strings.HasPrefix(lit, "$"):
		s := g.stringValue(pr)
		s = s[:min(len(s), 1+g.pick(4))]
		return x + " " + []string{"STARTS WITH", "ENDS WITH", "CONTAINS"}[g.pick(3)] + " " + quote(s)
	case r < 60 && pr.Type != graphschema.PropString:
		return x + " " + []string{"<", "<=", ">", ">="}[g.pick(4)] + " " + lit
	case r < 66:
		return x + " <> " + lit
	}
	return x + " = " + lit
}

// scalar is a scalar expression over b and its type.
func (g *Generator) scalar(b binding) (string, graphschema.PropType) {
	props := g.propsOf(b)
	if len(props) == 0 {
		return "label(" + b.name + ")", graphschema.PropString
	}
	pr := props[g.pick(len(props))]
	x := b.name + "." + pr.Name
	switch r := g.pick(100); {
	case r < 6:
		return "label(" + b.name + ")", graphschema.PropString
	case r < 12 && pr.Type == graphschema.PropString:
		return "coalesce(" + x + ", 'none')", pr.Type
	case r < 16 && pr.Type == graphschema.PropString:
		return []string{"lower", "upper", "size"}[g.pick(3)] + "(" + x + ")", pr.Type
	case r < 22 && pr.Type != graphschema.PropString:
		return x + " " + []string{"+ 1", "* 2", "- 3"}[g.pick(3)], pr.Type
	case r < 28 && pr.Type != graphschema.PropString:
		return "CASE WHEN " + x + " > " + g.literal(pr) + " THEN 'hi' ELSE 'lo' END", graphschema.PropString
	case r < 31:
		return "CASE " + x + " WHEN " + g.literal(pr) + " THEN 1 ELSE 0 END", graphschema.PropInt
	}
	return x, pr.Type
}

func (g *Generator) plainReturn(p *parts, binds []binding) {
	p.distinct = g.chance(15)
	bs := g.propBindings(binds)
	var aliases []string
	for i := range 1 + g.pick(3) {
		alias := fmt.Sprintf("c%d", i)
		switch r := g.pick(100); {
		case r < 12:
			all := binds[g.pick(len(binds))]
			p.ret = append(p.ret, all.name+" AS "+alias)
		case r < 16 && p.path != "":
			p.ret = append(p.ret, []string{"p", "length(p)", "nodes(p)", "rels(p)"}[g.pick(4)]+" AS "+alias)
		default:
			x, _ := g.scalar(bs[g.pick(len(bs))])
			if g.chance(20) && !slices.Contains(p.ret, x) {
				p.ret = append(p.ret, x)
				continue
			}
			p.ret = append(p.ret, x+" AS "+alias)
		}
		aliases = append(aliases, alias)
	}
	g.orderAndPage(p, aliases, bs)
}

// orderAndPage adds ORDER BY over aliases (or, without DISTINCT, a property
// of bs), SKIP and LIMIT.
func (g *Generator) orderAndPage(p *parts, aliases []string, bs []binding) {
	var have []string
	for _, item := range p.ret {
		if _, a, ok := strings.Cut(item, " AS "); ok {
			have = append(have, a)
		}
	}
	if g.chance(50) && (len(have) > 0 || !p.distinct && len(bs) > 0) {
		for range 1 + g.pick(2) {
			var key string
			// Mostly an alias; sometimes a property even after DISTINCT or
			// aggregation, which the graph engine accepts when it names a projected
			// expression's input.
			if len(have) > 0 && (len(bs) == 0 || g.chance(70)) {
				key = have[g.pick(len(have))]
			} else {
				key, _ = g.scalar(bs[g.pick(len(bs))])
			}
			if g.chance(50) {
				key += " DESC"
			}
			p.order = append(p.order, key)
		}
	}
	if g.chance(15) {
		p.skip = 1 + g.pick(3)
	}
	if g.chance(40) {
		p.limit = []int{1, 3, 5, 10, 25}[g.pick(5)]
	}
}

// aggregate is an aggregate expression over bs.
func (g *Generator) aggregate(bs []binding) string {
	b := bs[g.pick(len(bs))]
	props := g.propsOf(b)
	switch r := g.pick(100); {
	case r < 25:
		return "count(*)"
	case r < 35:
		return "count(" + b.name + ")"
	case r < 45 || len(props) == 0:
		return "count(DISTINCT " + b.name + ")"
	}
	pr := props[g.pick(len(props))]
	x := b.name + "." + pr.Name
	if pr.Type == graphschema.PropString {
		return []string{"collect(", "collect(DISTINCT ", "count(DISTINCT ", "min(", "max("}[g.pick(5)] + x + ")"
	}
	return []string{"sum(", "avg(", "min(", "max(", "collect(", "collect(DISTINCT "}[g.pick(6)] + x + ")"
}

func (g *Generator) aggregateReturn(p *parts, binds []binding) {
	bs := g.propBindings(binds)
	var aliases []string
	for i := range g.pick(3) {
		x, _ := g.scalar(bs[g.pick(len(bs))])
		alias := fmt.Sprintf("k%d", i)
		p.ret = append(p.ret, x+" AS "+alias)
		aliases = append(aliases, alias)
	}
	for i := range 1 + g.pick(3) {
		alias := fmt.Sprintf("g%d", i)
		p.ret = append(p.ret, g.aggregate(bs)+" AS "+alias)
		aliases = append(aliases, alias)
	}
	g.orderAndPage(p, aliases, bs)
}

func (g *Generator) withAggregate(p *parts, binds []binding) {
	bs := g.propBindings(binds)
	key, _ := g.scalar(bs[g.pick(len(bs))])
	with := "WITH " + key + " AS k, " + g.aggregate(bs) + " AS v"
	if g.chance(40) {
		with += " WHERE v " + []string{"> 1", "IS NOT NULL", "<> 0"}[g.pick(3)]
	}
	p.with = with
	p.ret = []string{"k AS k", "v AS v"}
	if g.chance(30) {
		p.ret = []string{"count(*) AS n", "collect(k) AS ks"}
	}
	g.orderAndPage(p, nil, nil)
}

// withOrderedCollect is WITH … ORDER BY … LIMIT followed by collect(): the
// order the collect sees is the WITH's.
func (g *Generator) withOrderedCollect(p *parts, binds []binding) {
	nodes := g.nodeBindings(binds)
	b := nodes[g.pick(len(nodes))]
	key := b.name + ".id"
	if g.chance(50) {
		key += " DESC"
	}
	p.with = "WITH " + b.name + " ORDER BY " + key
	if g.chance(60) {
		p.with += " LIMIT " + strconv.Itoa(1+g.pick(5))
	}
	p.ret = []string{"collect(" + b.name + ".id) AS ids"}
	if g.chance(40) {
		p.ret = append(p.ret, "count(*) AS n")
	}
}

func (g *Generator) unwindCollect(p *parts, binds []binding) {
	bs := g.propBindings(binds)
	x, _ := g.scalar(bs[g.pick(len(bs))])
	distinct := ""
	if g.chance(40) {
		distinct = "DISTINCT "
	}
	p.with = "WITH collect(" + distinct + x + ") AS xs UNWIND xs AS x"
	p.ret = []string{"x AS x"}
	if g.chance(40) {
		p.ret = []string{"x AS x", "count(*) AS n"}
	}
	g.orderAndPage(p, nil, nil)
}

// unwindSeed is UNWIND [ids] AS x MATCH (a:L {id: x}) … RETURN.
func (g *Generator) unwindSeed(p *parts) {
	l := g.labels[g.pick(len(g.labels))]
	var ids []string
	for range 1 + g.pick(4) {
		ids = append(ids, quote(g.stringValue(graphschema.Prop{Name: "id", Type: graphschema.PropString})))
	}
	p.unwind = "UNWIND [" + strings.Join(ids, ", ") + "] AS x"
	v := g.varName("a")
	p.hops = []string{"(" + v + ":" + graphschema.CypherLabel(l.name) + " {id: x})"}
	binds := []binding{{name: v, label: l.name}}
	if g.chance(50) {
		text, _, bs := g.hop(l.name, false)
		p.hops = append(p.hops, text)
		binds = append(binds, bs...)
	}
	if g.chance(50) {
		g.aggregateReturn(p, binds)
		return
	}
	g.plainReturn(p, binds)
}

// shortest is a dialect * SHORTEST between two bound ids.
func (g *Generator) shortest(p *parts) {
	id := graphschema.Prop{Name: "id", Type: graphschema.PropString}
	from, to := quote(g.stringValue(id)), quote(g.stringValue(id))
	dir := []string{"-[r* SHORTEST 1..%d]->", "-[r* SHORTEST 1..%d]-", "<-[r* SHORTEST 1..%d]-"}[g.pick(3)]
	types := ""
	if g.chance(40) {
		rel := g.rels[g.pick(len(g.rels))]
		types = ":" + rel.Name
	}
	rel := fmt.Sprintf(dir, 2+g.pick(4))
	rel = strings.Replace(rel, "r*", "r"+types+"*", 1)
	// ALL SHORTEST crashes liblbug (a segmentation fault in the test
	// process) when the destination matches no node or is the source, so it
	// is only generated between two distinct ids of the graph.
	if ids := g.values["id"]; len(ids) > 1 && g.chance(15) {
		i, j := g.pick(len(ids)), g.pick(len(ids))
		if ids[i] != ids[j] {
			from, to = quote(ids[i]), quote(ids[j])
			rel = strings.Replace(rel, "SHORTEST", "ALL SHORTEST", 1)
		}
	}
	p.path = "p"
	p.hops = []string{"(a {id: " + from + "})", rel + "(b {id: " + to + "})"}
	p.ret = [][]string{
		{"p AS p", "length(p) AS len"},
		{"length(r) AS len", "b.id AS dst"},
		{"nodes(p) AS ns"},
		{"count(*) AS paths"},
	}[g.pick(4)]
}

// Shrink returns q's one-step reductions, smallest first: each drops one
// part. A caller keeps the first reduction that still shows the divergence
// and shrinks again from it.
func Shrink(q Query) []Query {
	p := q.p
	var out []Query
	add := func(c parts) {
		if c.render() != p.render() {
			out = append(out, c.query())
		}
	}
	clone := func() parts {
		c := p
		c.hops = slices.Clone(p.hops)
		c.where = slices.Clone(p.where)
		c.optional = slices.Clone(p.optional)
		c.ret = slices.Clone(p.ret)
		c.order = slices.Clone(p.order)
		return c
	}
	if p.with != "" {
		c := clone()
		c.with = ""
		add(c)
	}
	for i := range p.optional {
		c := clone()
		c.optional = slices.Delete(c.optional, i, i+1)
		add(c)
	}
	if len(p.hops) > 1 {
		c := clone()
		c.hops = c.hops[:len(c.hops)-1]
		if len(c.hops) == 1 {
			c.path = ""
		}
		add(c)
	}
	for i := range p.where {
		c := clone()
		c.where = slices.Delete(c.where, i, i+1)
		add(c)
	}
	if p.unwind != "" {
		c := clone()
		c.unwind = ""
		add(c)
	}
	if p.skip >= 0 {
		c := clone()
		c.skip = -1
		add(c)
	}
	if p.limit >= 0 {
		c := clone()
		c.limit = -1
		add(c)
	}
	if len(p.order) > 0 {
		c := clone()
		c.order = nil
		add(c)
	}
	for i := range p.order {
		if len(p.order) > 1 {
			c := clone()
			c.order = slices.Delete(c.order, i, i+1)
			add(c)
		}
	}
	if p.distinct {
		c := clone()
		c.distinct = false
		add(c)
	}
	for i := range p.ret {
		if len(p.ret) > 1 {
			c := clone()
			c.ret = slices.Delete(c.ret, i, i+1)
			add(c)
		}
	}
	return out
}
