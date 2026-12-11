package cypher

import (
	"context"
	"strconv"
	"strings"
)

// maxDepth bounds expression and pattern nesting, so a hostile query cannot
// exhaust the stack.
const maxDepth = 200

// Size caps. Binding and planning a query cost time and memory in proportion
// to its size, so a query past any of them is refused before an AST is
// complete. Each sits far above the shipped queries' largest (testdata/corpus
// and the catalogue examples: 619 bytes, 76 AST nodes, 18 pattern elements).
const (
	// MaxQueryBytes caps the query text, checked before it is lexed.
	MaxQueryBytes = 64 << 10
	// MaxASTNodes caps the syntax nodes the parser builds, counted as each
	// one is created, speculative ones included.
	MaxASTNodes = 50_000
	// MaxPatternElements caps the nodes and relationships of every pattern
	// in the query together: MATCH, subquery, path-expression and
	// comprehension patterns alike.
	MaxPatternElements = 256
)

// ctxCheckEvery is how many AST nodes are built between context checks.
const ctxCheckEvery = 1024

// Parse parses one read-only Cypher statement. A trailing ';' is allowed;
// anything after it is refused as a second statement. Every error is an
// *Error.
func Parse(q string) (*Query, error) {
	return ParseContext(context.Background(), q)
}

// LengthRefusal is why q is refused for its length, or "" when it is
// within MaxQueryBytes. It reads only len(q), so a transport checks it
// before anything lexes the text.
func LengthRefusal(q string) string {
	if len(q) <= MaxQueryBytes {
		return ""
	}
	return "the query is " + strconv.Itoa(len(q)) + " bytes long, over the limit of " + strconv.Itoa(MaxQueryBytes) + " bytes"
}

// ParseContext is Parse, stopped with ctx's error once ctx is done.
func ParseContext(ctx context.Context, q string) (*Query, error) {
	if msg := LengthRefusal(q); msg != "" {
		return nil, &Error{Pos: Pos{Line: 1, Col: 1}, Code: CodeTooComplex, Message: msg}
	}
	toks, lerr := lex(q)
	if lerr != nil {
		return nil, lerr
	}
	if err := refuseForbidden(toks); err != nil {
		return nil, err
	}
	p := &parser{src: q, toks: toks, memo: map[memoKey]memoEntry{}, done: ctx}
	query, err := p.run()
	if err != nil {
		return nil, err
	}
	return query, nil
}

// refuseForbidden refuses a write/IO keyword wherever it appears as a bare
// word. Checking every token, not only clause positions, keeps read-only
// enforcement independent of the grammar (see forbiddenWords).
func refuseForbidden(toks []token) *Error {
	for _, t := range toks {
		if w := t.upper(); forbiddenWords[w] {
			return &Error{Pos: t.pos, Code: CodeNotReadOnly,
				Message: "keyword " + w + " is not permitted: queries are read-only",
				Hint:    readOnlyHint + "; backtick-quote a name that is spelled " + w}
		}
	}
	return nil
}

// parser is a recursive-descent parser over the token slice. Grammar
// violations panic with *Error (fail) and Parse recovers them, which keeps
// each rule a straight line; speculative parses (attempt) recover the same
// way and rewind.
type parser struct {
	src   string
	toks  []token
	i     int
	depth int
	ctx   exprContext
	memo  map[memoKey]memoEntry
	// done stops the parse; nodes and elements count what it has built
	// against MaxASTNodes and MaxPatternElements.
	done     context.Context
	nodes    int
	elements int
}

// stopped carries ctx's error out of a parse.
type stopped struct{ err error }

// exprContext switches off the two operators that collide with surrounding
// syntax. Every bracketing construct resets it.
type exprContext struct {
	noPipe  bool // '|' ends the expression (comprehensions) instead of being bitwise OR
	noLabel bool // ':' ends the expression (slices) instead of starting a label check
}

type memoKey struct {
	rule int
	at   int
}

type memoEntry struct {
	node any
	end  int
	ok   bool
}

func (p *parser) run() (q *Query, err error) {
	defer func() {
		if r := recover(); r != nil {
			if s, ok := r.(stopped); ok {
				q, err = nil, s.err
				return
			}
			e, ok := r.(*Error)
			if !ok {
				panic(r)
			}
			q, err = nil, e
		}
	}()
	q = p.parseQuery()
	if p.accept(tokSemicolon) {
		if t := p.peek(); t.kind != tokEOF {
			p.failNotReadOnlyAt(t, "only one statement is allowed; found a second one after ';'", readOnlyHint)
		}
	}
	if !p.is(tokEOF) {
		p.failExpected("the end of the query")
	}
	return q, nil
}

// --- token helpers ---

func (p *parser) peek() token { return p.toks[p.i] }

func (p *parser) peekAt(k int) token {
	if p.i+k < len(p.toks) {
		return p.toks[p.i+k]
	}
	return p.toks[len(p.toks)-1]
}

func (p *parser) next() token {
	t := p.toks[p.i]
	if t.kind != tokEOF {
		p.i++
	}
	return t
}

func (p *parser) is(kind tokenKind) bool { return p.peek().kind == kind }

func (p *parser) isWord(w string) bool { return p.peek().upper() == w }

func (p *parser) accept(kind tokenKind) bool {
	if p.is(kind) {
		p.i++
		return true
	}
	return false
}

func (p *parser) acceptWord(w string) bool {
	if p.isWord(w) {
		p.i++
		return true
	}
	return false
}

func (p *parser) expect(kind tokenKind, what string) token {
	if !p.is(kind) {
		p.failExpected(what)
	}
	return p.next()
}

func (p *parser) expectWord(w string) token {
	if !p.isWord(w) {
		p.failExpected(w)
	}
	return p.next()
}

// --- errors ---

func (p *parser) fail(t token, code, msg, hint string) {
	panic(&Error{Pos: t.pos, Code: code, Message: msg, Hint: hint})
}

func (p *parser) failExpected(what string) {
	t := p.peek()
	if t.kind == tokEOF {
		p.fail(t, CodeUnexpectedEnd, "expected "+what+", but the query ended", "")
	}
	if w := t.upper(); reservedWords[w] {
		p.fail(t, CodeUnexpectedToken, "expected "+what+", found reserved word "+w, "")
	}
	p.fail(t, CodeUnexpectedToken, "expected "+what+", found "+t.describe(), "")
}

func (p *parser) failNotReadOnlyAt(t token, msg, hint string) {
	p.fail(t, CodeNotReadOnly, msg, hint)
}

// enter and leave bound nesting depth.
func (p *parser) enter() {
	p.depth++
	if p.depth > maxDepth {
		p.fail(p.peek(), CodeTooComplex, "the query nests too deeply", "")
	}
}

func (p *parser) leave() { p.depth-- }

// node counts one AST node about to be built, refusing the query past
// MaxASTNodes, and stops the parse once its context is done.
func (p *parser) node() {
	p.nodes++
	if p.nodes > MaxASTNodes {
		p.fail(p.peek(), CodeTooComplex, "the query has more than "+strconv.Itoa(MaxASTNodes)+" syntax nodes, the limit",
			"split it into smaller queries")
	}
	if p.nodes%ctxCheckEvery == 0 && p.done.Err() != nil {
		panic(stopped{p.done.Err()})
	}
}

// element counts one pattern node or relationship about to be built,
// refusing the query past MaxPatternElements.
func (p *parser) element() {
	p.node()
	p.elements++
	if p.elements > MaxPatternElements {
		p.fail(p.peek(), CodeTooComplex, "the query's patterns have more than "+strconv.Itoa(MaxPatternElements)+
			" nodes and relationships in all, the limit", "match a long chain with a variable-length relationship, [*min..max]")
	}
}

// grouped parses f in a fresh expression context, as every bracketing
// construct does.
func (p *parser) grouped(f func()) {
	saved := p.ctx
	p.ctx = exprContext{}
	f()
	p.ctx = saved
}

// attempt runs f speculatively. On a grammar error it rewinds and reports
// false; on success it keeps the tokens f consumed. Results are memoized per
// (rule, position), so nested speculation stays linear.
func (p *parser) attempt(rule int, f func() any) (node any, ok bool) {
	key := memoKey{rule, p.i}
	if m, hit := p.memo[key]; hit && m.ok {
		p.i = m.end
		return m.node, true
	} else if hit {
		return nil, false
	}
	start, depth, ctx := p.i, p.depth, p.ctx
	defer func() {
		if r := recover(); r != nil {
			if e, isErr := r.(*Error); !isErr || e.Code == CodeTooComplex {
				panic(r)
			}
			p.i, p.depth, p.ctx = start, depth, ctx
			p.memo[key] = memoEntry{}
			node, ok = nil, false
		}
	}()
	node = f()
	p.memo[key] = memoEntry{node: node, end: p.i, ok: true}
	return node, true
}

// --- names ---

// parseName parses a symbolic name: a bare word that is not reserved, or a
// backtick-quoted name. what describes the name for error messages.
func (p *parser) parseName(what string) (string, Pos) {
	t := p.peek()
	switch t.kind {
	case tokQuoted:
		p.i++
		if t.text == "" {
			p.fail(t, CodeSyntax, "a backtick-quoted "+what+" cannot be empty", "")
		}
		return t.text, t.pos
	case tokWord:
		if w := t.upper(); reservedWords[w] {
			p.fail(t, CodeReservedWord, w+" is a reserved word and cannot be a bare "+what,
				"backtick-quote it: `"+t.text+"`")
		}
		p.i++
		return t.text, t.pos
	}
	p.failExpected(what)
	return "", Pos{}
}

// isNameStart reports whether the current token can start a symbolic name.
func (p *parser) isNameStart() bool {
	t := p.peek()
	return t.kind == tokQuoted || (t.kind == tokWord && !reservedWords[t.upper()])
}

// --- query structure ---

func (p *parser) parseQuery() *Query {
	p.node()
	q := &Query{Head: p.parseSingleQuery()}
	for p.isWord("UNION") {
		p.node()
		u := &Union{Pos: p.next().pos}
		u.All = p.acceptWord("ALL")
		u.Query = p.parseSingleQuery()
		q.Unions = append(q.Unions, u)
	}
	return q
}

func (p *parser) parseSingleQuery() *SingleQuery {
	p.node()
	sq := &SingleQuery{}
	for {
		c := p.parseClause()
		sq.Clauses = append(sq.Clauses, c)
		if _, ok := c.(*Return); ok {
			if p.isClauseStart() {
				p.fail(p.peek(), CodeSyntax, "RETURN must be the last clause of a query",
					"use WITH to pass results on to further clauses")
			}
			return sq
		}
		if p.is(tokEOF) || p.is(tokSemicolon) || p.isWord("UNION") {
			p.fail(p.peek(), CodeSyntax, "the query must end with a RETURN clause", "add RETURN with the values to return")
		}
	}
}

func (p *parser) isClauseStart() bool {
	switch p.peek().upper() {
	case "MATCH", "OPTIONAL", "UNWIND", "WITH", "RETURN":
		return true
	}
	return false
}

func (p *parser) parseClause() Clause {
	t := p.peek()
	switch t.upper() {
	case "MATCH":
		return p.parseMatch(false)
	case "OPTIONAL":
		p.i++
		if !p.isWord("MATCH") {
			p.failExpected("MATCH after OPTIONAL")
		}
		c := p.parseMatch(true)
		c.Pos = t.pos
		return c
	case "UNWIND":
		p.i++
		p.node()
		u := &Unwind{Pos: t.pos, Expr: p.parseExpr()}
		p.expectWord("AS")
		u.Variable, _ = p.parseName("variable")
		return u
	case "WITH":
		p.i++
		p.node()
		w := &With{Pos: t.pos, Projection: p.parseProjection()}
		if p.acceptWord("WHERE") {
			w.Where = p.parseExpr()
		}
		return w
	case "RETURN":
		p.i++
		p.node()
		return &Return{Pos: t.pos, Projection: p.parseProjection()}
	}
	if w := t.upper(); statementWords[w] {
		p.failNotReadOnlyAt(t, w+" is not permitted: queries are read-only", readOnlyHint)
	}
	p.failExpected("a clause (MATCH, OPTIONAL MATCH, UNWIND, WITH or RETURN)")
	return nil
}

func (p *parser) parseMatch(optional bool) *Match {
	p.node()
	m := &Match{Optional: optional, Pos: p.next().pos}
	m.Pattern = p.parsePattern()
	if p.acceptWord("WHERE") {
		m.Where = p.parseExpr()
	}
	if p.acceptWord("HINT") {
		m.Hint = p.parseJoinNode()
	}
	return m
}

// parseJoinNode parses a dialect join hint. The grammar's left recursion reads
// as a left-to-right chain whose JOIN operands are names or parenthesized
// hints.
func (p *parser) parseJoinNode() *JoinNode {
	p.enter()
	defer p.leave()
	n := p.parseJoinPrimary()
	for {
		switch {
		case p.acceptWord("JOIN"):
			p.node()
			n = &JoinNode{JoinLeft: n, JoinRight: p.parseJoinPrimary()}
		case p.isWord("MULTI_JOIN"):
			p.node()
			m := &JoinNode{MultiBase: n}
			for p.acceptWord("MULTI_JOIN") {
				name, _ := p.parseName("table name")
				m.MultiNames = append(m.MultiNames, name)
			}
			n = m
		default:
			return n
		}
	}
}

func (p *parser) parseJoinPrimary() *JoinNode {
	if p.accept(tokLParen) {
		n := p.parseJoinNode()
		p.expect(tokRParen, "')' to close the join hint")
		return n
	}
	name, _ := p.parseName("table name")
	p.node()
	return &JoinNode{Name: name}
}

// parseProjection parses the body WITH and RETURN share.
func (p *parser) parseProjection() *Projection {
	p.node()
	pr := &Projection{Distinct: p.acceptWord("DISTINCT")}
	pr.Items = p.parseProjectionItems()
	if p.isWord("ORDER") {
		p.i++
		p.expectWord("BY")
		for {
			p.node()
			si := &SortItem{Expr: p.parseExpr()}
			switch p.peek().upper() {
			case "DESC", "DESCENDING":
				si.Desc = true
				p.i++
			case "ASC", "ASCENDING":
				p.i++
			}
			pr.OrderBy = append(pr.OrderBy, si)
			if !p.accept(tokComma) {
				break
			}
		}
	}
	if p.acceptWord("SKIP") {
		pr.Skip = p.parseExpr()
	}
	if p.acceptWord("LIMIT") {
		pr.Limit = p.parseExpr()
	}
	return pr
}

func (p *parser) parseProjectionItems() *ProjectionItems {
	p.node()
	items := &ProjectionItems{}
	if p.accept(tokStar) {
		items.Star = true
		if !p.accept(tokComma) {
			return items
		}
	}
	for {
		start := p.peek()
		p.node()
		it := &ProjectionItem{Pos: start.pos, Expr: p.parseExpr()}
		it.Text = strings.TrimSpace(p.src[start.pos.Offset:p.toks[p.i-1].end])
		if p.acceptWord("AS") {
			it.Alias, _ = p.parseName("alias")
		}
		items.Items = append(items.Items, it)
		if !p.accept(tokComma) {
			return items
		}
	}
}

// parseDataType parses a dialect data type and returns it as canonical text:
// a name, then any [] / [n] suffixes; or STRUCT(…), UNION(…), MAP(k, v),
// DECIMAL(p, s).
func (p *parser) parseDataType() string {
	p.enter()
	defer p.leave()
	t := p.peek()
	if t.kind != tokWord && t.kind != tokQuoted {
		p.failExpected("a data type")
	}
	p.i++
	name := t.text
	var b strings.Builder
	b.WriteString(strings.ToUpper(name))
	if p.peek().kind == tokLParen {
		switch strings.ToUpper(name) {
		case "STRUCT", "UNION":
			p.i++
			b.WriteByte('(')
			for k := 0; ; k++ {
				if k > 0 {
					b.WriteString(", ")
				}
				field, _ := p.parseName("field name")
				b.WriteString(quoteName(field) + " " + p.parseDataType())
				if !p.accept(tokComma) {
					break
				}
			}
			p.expect(tokRParen, "')' to close the type")
			b.WriteByte(')')
		case "MAP":
			p.i++
			k := p.parseDataType()
			p.expect(tokComma, "',' between the MAP key and value types")
			v := p.parseDataType()
			p.expect(tokRParen, "')' to close the type")
			b.WriteString("(" + k + ", " + v + ")")
		case "DECIMAL":
			p.i++
			prec := p.expect(tokInt, "a DECIMAL precision").text
			p.expect(tokComma, "',' between DECIMAL precision and scale")
			scale := p.expect(tokInt, "a DECIMAL scale").text
			p.expect(tokRParen, "')' to close the type")
			b.WriteString("(" + prec + ", " + scale + ")")
		}
	}
	for p.accept(tokLBracket) {
		b.WriteByte('[')
		if p.is(tokInt) {
			b.WriteString(p.next().text)
		}
		p.expect(tokRBracket, "']' to close the list type")
		b.WriteByte(']')
	}
	return b.String()
}
