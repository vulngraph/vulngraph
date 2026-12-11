package cypher

import (
	"math"
	"strconv"
	"strings"
)

// String renders q as canonical Cypher: keywords upper-case, one clause per
// line, names backtick-quoted when they are keywords or not plain
// identifiers, and the fewest parentheses that keep the meaning. Parsing the
// output yields an AST equal to q (positions and item Text aside).
func (q *Query) String() string {
	pr := &printer{}
	pr.query(q)
	return pr.b.String()
}

// FormatExpr renders one expression as canonical Cypher.
func FormatExpr(e Expr) string {
	pr := &printer{}
	pr.expr(e, 0)
	return pr.b.String()
}

type printer struct {
	b   strings.Builder
	ctx exprContext
}

func (pr *printer) w(s string) { pr.b.WriteString(s) }

func (pr *printer) query(q *Query) {
	pr.single(q.Head)
	for _, u := range q.Unions {
		pr.w("\nUNION")
		if u.All {
			pr.w(" ALL")
		}
		pr.w("\n")
		pr.single(u.Query)
	}
}

func (pr *printer) single(sq *SingleQuery) {
	for i, c := range sq.Clauses {
		if i > 0 {
			pr.w("\n")
		}
		pr.clause(c)
	}
}

func (pr *printer) clause(c Clause) {
	switch c := c.(type) {
	case *Match:
		if c.Optional {
			pr.w("OPTIONAL ")
		}
		pr.w("MATCH ")
		pr.patternParts(c.Pattern)
		pr.where(c.Where)
		pr.hint(c.Hint)
	case *Unwind:
		pr.w("UNWIND ")
		pr.expr(c.Expr, 0)
		pr.w(" AS " + quoteName(c.Variable))
	case *With:
		pr.w("WITH ")
		pr.projection(c.Projection)
		pr.where(c.Where)
	case *Return:
		pr.w("RETURN ")
		pr.projection(c.Projection)
	}
}

func (pr *printer) where(e Expr) {
	if e != nil {
		pr.w(" WHERE ")
		pr.expr(e, 0)
	}
}

func (pr *printer) hint(j *JoinNode) {
	if j != nil {
		pr.w(" HINT ")
		pr.joinNode(j)
	}
}

func (pr *printer) joinNode(j *JoinNode) {
	switch {
	case j.JoinLeft != nil:
		pr.joinNode(j.JoinLeft)
		pr.w(" JOIN ")
		if j.JoinRight.Name != "" {
			pr.joinNode(j.JoinRight)
		} else {
			pr.w("(")
			pr.joinNode(j.JoinRight)
			pr.w(")")
		}
	case j.MultiBase != nil:
		pr.joinNode(j.MultiBase)
		for _, n := range j.MultiNames {
			pr.w(" MULTI_JOIN " + quoteName(n))
		}
	default:
		pr.w(quoteName(j.Name))
	}
}

func (pr *printer) projection(p *Projection) {
	if p.Distinct {
		pr.w("DISTINCT ")
	}
	pr.items(p.Items)
	for i, s := range p.OrderBy {
		if i == 0 {
			pr.w(" ORDER BY ")
		} else {
			pr.w(", ")
		}
		pr.expr(s.Expr, 0)
		if s.Desc {
			pr.w(" DESC")
		}
	}
	if p.Skip != nil {
		pr.w(" SKIP ")
		pr.expr(p.Skip, 0)
	}
	if p.Limit != nil {
		pr.w(" LIMIT ")
		pr.expr(p.Limit, 0)
	}
}

func (pr *printer) items(it *ProjectionItems) {
	if it.Star {
		pr.w("*")
	}
	for i, item := range it.Items {
		if i > 0 || it.Star {
			pr.w(", ")
		}
		pr.expr(item.Expr, 0)
		if item.Alias != "" {
			pr.w(" AS " + quoteName(item.Alias))
		}
	}
}

func (pr *printer) patternParts(parts []*PatternPart) {
	for i, part := range parts {
		if i > 0 {
			pr.w(", ")
		}
		if part.Variable != "" {
			pr.w(quoteName(part.Variable) + " = ")
		}
		switch part.Shortest {
		case PathShortest:
			pr.w("shortestPath(")
		case PathAllShortestPaths:
			pr.w("allShortestPaths(")
		}
		pr.element(part.Element)
		if part.Shortest != PathPlain {
			pr.w(")")
		}
	}
}

func (pr *printer) element(el *PatternElement) {
	saved := pr.ctx
	pr.ctx = exprContext{}
	defer func() { pr.ctx = saved }()
	pr.node(el.Nodes[0])
	for i, r := range el.Rels {
		pr.rel(r)
		pr.node(el.Nodes[i+1])
	}
}

func (pr *printer) node(n *NodePattern) {
	pr.w("(" + quoteName(n.Variable))
	pr.labels(n.Labels)
	if n.Properties != nil {
		if n.Variable != "" || len(n.Labels) > 0 {
			pr.w(" ")
		}
		pr.props(n.Properties)
	}
	pr.w(")")
}

func (pr *printer) labels(labels []string) {
	for i, l := range labels {
		if i == 0 {
			pr.w(":")
		} else {
			pr.w("|")
		}
		pr.w(quoteName(l))
	}
}

func (pr *printer) props(entries []*MapEntry) {
	pr.w("{")
	for i, e := range entries {
		if i > 0 {
			pr.w(", ")
		}
		pr.w(quoteName(e.Key) + ": ")
		pr.expr(e.Value, 0)
	}
	pr.w("}")
}

func (pr *printer) rel(r *RelPattern) {
	if r.Direction == DirectionIn {
		pr.w("<-")
	} else {
		pr.w("-")
	}
	if r.Variable != "" || len(r.Types) > 0 || r.Recursive != nil || r.Properties != nil {
		pr.w("[" + quoteName(r.Variable))
		pr.labels(r.Types)
		if r.Recursive != nil {
			pr.recursive(r.Recursive)
		}
		if r.Properties != nil {
			pr.w(" ")
			pr.props(r.Properties)
		}
		pr.w("]")
	}
	if r.Direction == DirectionOut {
		pr.w("->")
	} else {
		pr.w("-")
	}
}

var recursiveKindText = map[RecursiveKind]string{
	RecursiveShortest: " SHORTEST", RecursiveAllShortest: " ALL SHORTEST", RecursiveWShortest: " WSHORTEST",
	RecursiveAllWShortest: " ALL WSHORTEST", RecursiveTrail: " TRAIL", RecursiveAcyclic: " ACYCLIC",
}

func (pr *printer) recursive(rec *Recursive) {
	pr.w("*" + recursiveKindText[rec.Kind])
	if rec.Kind == RecursiveWShortest || rec.Kind == RecursiveAllWShortest {
		pr.w("(" + quoteName(rec.WeightProperty) + ")")
	}
	if rec.Kind != RecursiveWalk && (rec.Min != nil || rec.Max != nil) {
		pr.w(" ")
	}
	switch {
	case rec.Min != nil && rec.Max != nil && *rec.Min == *rec.Max:
		pr.w(strconv.FormatInt(*rec.Min, 10))
	case rec.Min != nil || rec.Max != nil:
		if rec.Min != nil {
			pr.w(strconv.FormatInt(*rec.Min, 10))
		}
		pr.w("..")
		if rec.Max != nil {
			pr.w(strconv.FormatInt(*rec.Max, 10))
		}
	}
	if f := rec.Filter; f != nil {
		pr.w(" (" + quoteName(f.RelVariable) + ", " + quoteName(f.NodeVariable))
		if f.Where != nil {
			pr.w(" | WHERE ")
			pr.withCtx(exprContext{noPipe: true}, func() { pr.expr(f.Where, 0) })
		}
		if f.RelProjection != nil {
			pr.w(" | ")
			pr.bracedItems(f.RelProjection)
			pr.w(", ")
			pr.bracedItems(f.NodeProjection)
		}
		pr.w(")")
	}
}

func (pr *printer) bracedItems(it *ProjectionItems) {
	pr.w("{")
	pr.items(it)
	pr.w("}")
}

func (pr *printer) withCtx(ctx exprContext, f func()) {
	saved := pr.ctx
	pr.ctx = ctx
	f()
	pr.ctx = saved
}

func quoteString(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			b.WriteString(`\\`)
		case '\'':
			b.WriteString(`\'`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			// The 8-digit form: a 4-digit \u followed by hex digits would
			// lex as one 8-digit escape.
			if c < 0x20 || c == 0x7f {
				b.WriteString(`\U000000` + strconv.FormatUint(uint64(c)>>4, 16) + strconv.FormatUint(uint64(c)&0xf, 16))
				continue
			}
			b.WriteByte(c)
		}
	}
	b.WriteByte('\'')
	return b.String()
}

func formatFloat(v float64) string {
	s := strings.Replace(strconv.FormatFloat(v, 'g', -1, 64), "e+", "e", 1)
	if !strings.ContainsAny(s, ".e") {
		s += ".0"
	}
	return s
}

func formatParam(name string) string {
	allDigits := name != ""
	for i := 0; i < len(name); i++ {
		allDigits = allDigits && isDigit(name[i])
	}
	if (allDigits && (name == "0" || name[0] != '0')) || isPlainIdent(name) {
		return "$" + name
	}
	return "$`" + strings.ReplaceAll(name, "`", "``") + "`"
}

func isNegativeNumber(e Expr) bool {
	switch e := e.(type) {
	case *IntLit:
		return e.Value < 0
	case *FloatLit:
		return math.Signbit(e.Value)
	}
	return false
}

func isNumber(e Expr) bool {
	switch e.(type) {
	case *IntLit, *FloatLit:
		return true
	}
	return false
}
