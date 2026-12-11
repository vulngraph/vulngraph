package cypher

import (
	"math/big"
	"strconv"
	"strings"
)

// Expression grammar, loosest to tightest (the dialect's Cypher.g4 order):
//
//	OR, XOR, AND            left-associative
//	NOT                     prefix
//	= <> < <= > >=          one comparison; a < b < c is refused
//	|  &  << >>  + -  * / %  ^   left-associative (precedence climbing)
//	IN, STARTS WITH, ENDS WITH, CONTAINS, =~, [i], [a..b], IS [NOT] NULL
//	                        postfix on a unary operand; the right side of IN
//	                        and the string operators is an atom with lookups
//	- +                     prefix
//	!                       postfix factorial
//	.key, :Label            lookups on an atom
//
// The postfix row is where the dialect differs from openCypher: a + b IN c is
// a + (b IN c). Queries ran on the graph engine with that reading, so it is kept.

// Speculative-parse rules, for memoization.
const (
	rulePathPattern = iota
	ruleListComprehension
	rulePatternComprehension
)

func (p *parser) parseExpr() Expr {
	p.enter()
	defer p.leave()
	return p.parseOr()
}

func (p *parser) parseOr() Expr {
	l := p.parseXor()
	for p.isWord("OR") {
		p.i++
		p.node()
		l = &Binary{Op: OpOr, Left: l, Right: p.parseXor(), Pos: l.Position()}
	}
	return l
}

func (p *parser) parseXor() Expr {
	l := p.parseAnd()
	for p.isWord("XOR") {
		p.i++
		p.node()
		l = &Binary{Op: OpXor, Left: l, Right: p.parseAnd(), Pos: l.Position()}
	}
	return l
}

func (p *parser) parseAnd() Expr {
	l := p.parseNot()
	for p.isWord("AND") {
		p.i++
		p.node()
		l = &Binary{Op: OpAnd, Left: l, Right: p.parseNot(), Pos: l.Position()}
	}
	return l
}

func (p *parser) parseNot() Expr {
	if p.isWord("NOT") {
		t := p.next()
		p.enter()
		defer p.leave()
		p.node()
		return &Unary{Op: OpNot, Operand: p.parseNot(), Pos: t.pos}
	}
	return p.parseComparison()
}

var comparisonOps = map[tokenKind]BinaryOp{
	tokEq: OpEq, tokNeq: OpNeq, tokLt: OpLt, tokLe: OpLe, tokGt: OpGt, tokGe: OpGe,
}

func (p *parser) parseComparison() Expr {
	l := p.parseArith(0)
	if p.is(tokBangEq) {
		p.fail(p.peek(), CodeUnexpectedToken, "'!=' is not a Cypher operator", "use <> for not-equal")
	}
	op, ok := comparisonOps[p.peek().kind]
	if !ok {
		return l
	}
	p.i++
	p.node()
	e := &Binary{Op: op, Left: l, Right: p.parseArith(0), Pos: l.Position()}
	if _, chained := comparisonOps[p.peek().kind]; chained || p.is(tokBangEq) {
		p.fail(p.peek(), CodeSyntax, "comparisons cannot be chained", "write a < b AND b < c")
	}
	return e
}

// arithLevels are the left-associative binary operators between comparison
// and the postfix operators, loosest first.
var arithLevels = []map[tokenKind]BinaryOp{
	{tokPipe: OpBitOr},
	{tokAmp: OpBitAnd},
	{tokShiftL: OpShiftL, tokShiftR: OpShiftR},
	{tokPlus: OpAdd, tokMinus: OpSub},
	{tokStar: OpMul, tokSlash: OpDiv, tokPercent: OpMod},
	{tokCaret: OpPow},
}

// parseArith is precedence climbing over arithLevels.
func (p *parser) parseArith(level int) Expr {
	if level == len(arithLevels) {
		return p.parsePostfix()
	}
	l := p.parseArith(level + 1)
	for {
		op, ok := arithLevels[level][p.peek().kind]
		if !ok || (op == OpBitOr && p.ctx.noPipe) {
			return l
		}
		p.i++
		p.node()
		l = &Binary{Op: op, Left: l, Right: p.parseArith(level + 1), Pos: l.Position()}
	}
}

// parsePostfix parses a unary operand followed by any run of IN, string,
// list and null operators.
func (p *parser) parsePostfix() Expr {
	x := p.parseUnary()
	for {
		t := p.peek()
		switch {
		case t.upper() == "IN":
			p.i++
			p.node()
			x = &Binary{Op: OpIn, Left: x, Right: p.parseLookups(), Pos: x.Position()}
		case t.upper() == "STARTS" || t.upper() == "ENDS":
			p.i++
			p.expectWord("WITH")
			op := OpStartsWith
			if t.upper() == "ENDS" {
				op = OpEndsWith
			}
			p.node()
			x = &Binary{Op: op, Left: x, Right: p.parseLookups(), Pos: x.Position()}
		case t.upper() == "CONTAINS":
			p.i++
			p.node()
			x = &Binary{Op: OpContains, Left: x, Right: p.parseLookups(), Pos: x.Position()}
		case t.kind == tokRegex:
			p.i++
			p.node()
			x = &Binary{Op: OpRegexMatch, Left: x, Right: p.parseLookups(), Pos: x.Position()}
		case t.upper() == "IS":
			p.i++
			p.node()
			n := &IsNull{Operand: x, Not: p.acceptWord("NOT"), Pos: x.Position()}
			p.expectWord("NULL")
			x = n
		case t.kind == tokLBracket:
			x = p.parseIndex(x)
		case t.kind == tokDot:
			// the dialect's grammar reads property lookups before list operators,
			// so l[1].k does not parse there (measured).
			p.fail(t, CodeUnsupported, "a property lookup cannot follow a list index or slice",
				"bind the element first: WITH l[1] AS e RETURN e.k")
		default:
			return x
		}
	}
}

// parseIndex parses [i], [a..b] or [a:b] after x. Either slice bound may be
// left out.
func (p *parser) parseIndex(x Expr) Expr {
	p.next() // [
	saved := p.ctx
	p.ctx = exprContext{noLabel: true}
	defer func() { p.ctx = saved }()
	var from Expr
	if !p.is(tokDotDot) && !p.is(tokColon) {
		from = p.parseExpr()
	}
	if p.accept(tokDotDot) || p.accept(tokColon) {
		p.node()
		s := &Slice{Subject: x, From: from, Pos: x.Position()}
		if !p.is(tokRBracket) {
			s.To = p.parseExpr()
		}
		p.expect(tokRBracket, "']' to close the slice")
		return s
	}
	p.expect(tokRBracket, "']' to close the index")
	p.node()
	return &Index{Subject: x, Index: from, Pos: x.Position()}
}

func (p *parser) parseUnary() Expr {
	t := p.peek()
	switch t.kind {
	case tokMinus:
		p.i++
		if lit := p.foldNegative(t); lit != nil {
			return lit
		}
		p.enter()
		defer p.leave()
		p.node()
		return &Unary{Op: OpNegate, Operand: p.parseUnary(), Pos: t.pos}
	case tokPlus:
		p.i++
		p.enter()
		defer p.leave()
		p.node()
		return &Unary{Op: OpPlus, Operand: p.parseUnary(), Pos: t.pos}
	}
	x := p.parseLookups()
	if p.is(tokBang) {
		p.i++
		p.node()
		return &Unary{Op: OpFactorial, Operand: x, Pos: x.Position()}
	}
	return x
}

// foldNegative turns a minus directly before a number literal into a negative
// literal, so the smallest int64 can be written. It declines when a lookup or
// factorial follows, which binds tighter than the minus.
func (p *parser) foldNegative(minus token) Expr {
	t := p.peek()
	if t.kind != tokInt && t.kind != tokFloat {
		return nil
	}
	switch p.peekAt(1).kind {
	case tokBang, tokDot:
		return nil
	case tokColon:
		if !p.ctx.noLabel {
			return nil
		}
	}
	p.i++
	if t.kind == tokFloat {
		v, _ := strconv.ParseFloat("-"+t.text, 64)
		p.node()
		return &FloatLit{Value: v, Pos: minus.pos}
	}
	return p.intLit("-"+t.text, t, minus.pos)
}

// parseLookups parses an atom followed by .key lookups and :Label checks.
func (p *parser) parseLookups() Expr {
	x := p.parseAtom()
	for {
		switch {
		case p.is(tokDot):
			x = p.parsePropertyLookup(x)
		case p.is(tokColon) && !p.ctx.noLabel:
			p.node()
			lc := &LabelCheck{Subject: x, Labels: p.parseLabels(false), Pos: x.Position()}
			if p.is(tokColon) {
				p.fail(p.peek(), CodeUnsupported, "a label check takes one label or alternatives, not a chain",
					"a node has exactly one label; write n:A|B")
			}
			x = lc
		default:
			return x
		}
	}
}

func (p *parser) parsePropertyLookup(x Expr) Expr {
	p.next() // .
	if t := p.peek(); t.kind == tokStar {
		p.i++
		p.node()
		return &PropertyAccess{Subject: x, Key: "*", Pos: x.Position()}
	}
	key, _ := p.parseName("property name")
	p.node()
	return &PropertyAccess{Subject: x, Key: key, Pos: x.Position()}
}

// intLit parses an integer literal: an INT64, or past its range an INT128
// as the dialect reads one (Big set); past INT128 it is refused.
func (p *parser) intLit(text string, t token, pos Pos) *IntLit {
	if v, err := strconv.ParseInt(text, 10, 64); err == nil {
		p.node()
		return &IntLit{Value: v, Pos: pos}
	}
	b, ok := new(big.Int).SetString(text, 10)
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	if !ok || b.Cmp(limit) >= 0 || b.Cmp(new(big.Int).Neg(limit)) < 0 {
		p.fail(t, CodeInvalidNumber, "integer "+text+" is out of the INT128 range", "")
	}
	p.node()
	return &IntLit{Big: b, Pos: pos}
}

func (p *parser) parseAtom() Expr {
	p.enter()
	defer p.leave()
	t := p.peek()
	switch t.kind {
	case tokInt:
		p.i++
		return p.intLit(t.text, t, t.pos)
	case tokFloat:
		p.i++
		v, _ := strconv.ParseFloat(t.text, 64)
		p.node()
		return &FloatLit{Value: v, Pos: t.pos}
	case tokString:
		p.i++
		p.node()
		return &StringLit{Value: t.text, Pos: t.pos}
	case tokParam:
		p.i++
		p.node()
		return &Parameter{Name: t.text, Pos: t.pos}
	case tokLBracket:
		return p.parseBracket()
	case tokLBrace:
		return p.parseMapLit()
	case tokLParen:
		return p.parseParen()
	case tokQuoted:
		if p.peekAt(1).kind == tokLParen {
			return p.parseFunctionCall()
		}
		name, pos := p.parseName("variable")
		p.node()
		return &Variable{Name: name, Pos: pos}
	case tokWord:
		return p.parseWordAtom(t)
	}
	p.failExpected("an expression")
	return nil
}

func (p *parser) parseWordAtom(t token) Expr {
	next := p.peekAt(1).kind
	switch w := t.upper(); {
	case w == "TRUE" || w == "FALSE":
		p.i++
		p.node()
		return &BoolLit{Value: w == "TRUE", Pos: t.pos}
	case w == "NULL":
		p.i++
		p.node()
		return &NullLit{Pos: t.pos}
	case w == "CASE":
		return p.parseCase()
	case w == "CAST" && next == tokLParen:
		return p.parseCast()
	case (w == "EXISTS" || w == "COUNT") && next == tokLBrace:
		return p.parseSubquery()
	case (w == "ALL" || w == "ANY" || w == "NONE" || w == "SINGLE") && next == tokLParen:
		return p.parseQuantifier()
	case reservedWords[w]:
		p.fail(t, CodeUnexpectedToken, "expected an expression, found reserved word "+w,
			"backtick-quote it if it is a name: `"+t.text+"`")
	case next == tokLParen:
		return p.parseFunctionCall()
	}
	name, pos := p.parseName("variable")
	p.node()
	return &Variable{Name: name, Pos: pos}
}

func (p *parser) parseFunctionCall() Expr {
	nameTok := p.next()
	p.node()
	f := &FunctionCall{Name: nameTok.text, Pos: nameTok.pos}
	p.next() // (
	p.grouped(func() {
		if strings.EqualFold(f.Name, "count") && p.is(tokStar) {
			p.i++
			f.Star = true
			return
		}
		f.Distinct = p.acceptWord("DISTINCT")
		for !p.is(tokRParen) {
			f.Args = append(f.Args, p.parseArgument())
			if !p.accept(tokComma) {
				break
			}
		}
	})
	p.expect(tokRParen, "')' to close the arguments of "+f.Name+"(…)")
	return f
}

// parseArgument parses a function argument: an expression, a dialect lambda
// (x -> body, (x, y) -> body) or a named argument (name := value).
func (p *parser) parseArgument() Expr {
	e := p.parseArgumentExpr()
	if l, ok := e.(*Lambda); ok {
		l.Text = strings.TrimSpace(p.src[l.Pos.Offset:p.toks[p.i-1].end])
	}
	return e
}

func (p *parser) parseArgumentExpr() Expr {
	start := p.peek()
	if p.isNameStart() {
		switch {
		case p.peekAt(1).kind == tokMinus && p.peekAt(2).kind == tokGt:
			name, _ := p.parseName("lambda parameter")
			p.i += 2
			p.node()
			return &Lambda{Params: []string{name}, Body: p.parseExpr(), Pos: start.pos}
		case p.peekAt(1).kind == tokColon && p.peekAt(2).kind == tokEq:
			name, _ := p.parseName("argument name")
			p.i += 2
			p.node()
			return &NamedArg{Name: name, Value: p.parseExpr(), Pos: start.pos}
		}
	}
	if start.kind == tokLParen {
		if params, ok := p.lambdaParams(); ok {
			p.node()
			return &Lambda{Params: params, Body: p.parseExpr(), Pos: start.pos}
		}
	}
	return p.parseExpr()
}

// lambdaParams consumes (a, b, …) -> when it is next and reports whether it did.
func (p *parser) lambdaParams() ([]string, bool) {
	k := 1
	var names []string
	for {
		t := p.peekAt(k)
		if t.kind != tokWord && t.kind != tokQuoted {
			return nil, false
		}
		names = append(names, t.text)
		k++
		if p.peekAt(k).kind == tokComma {
			k++
			continue
		}
		break
	}
	if p.peekAt(k).kind != tokRParen || p.peekAt(k+1).kind != tokMinus || p.peekAt(k+2).kind != tokGt {
		return nil, false
	}
	p.i++ // (
	for range names {
		p.parseName("lambda parameter")
		p.accept(tokComma)
	}
	p.i += 3 // ) - >
	return names, true
}

func (p *parser) parseCast() Expr {
	t := p.next()
	p.next() // (
	var e Expr
	p.grouped(func() {
		x := p.parseExpr()
		if p.acceptWord("AS") {
			p.node()
			e = &Cast{Expr: x, Type: p.parseDataType(), Pos: t.pos}
			return
		}
		p.expect(tokComma, "AS or ',' in CAST")
		p.node()
		e = &FunctionCall{Name: t.text, Args: []Expr{x, p.parseExpr()}, Pos: t.pos}
	})
	p.expect(tokRParen, "')' to close CAST")
	return e
}

func (p *parser) parseCase() Expr {
	t := p.next()
	p.node()
	c := &Case{Pos: t.pos}
	p.grouped(func() {
		if !p.isWord("WHEN") {
			c.Subject = p.parseExpr()
		}
		for p.acceptWord("WHEN") {
			p.node()
			w := &CaseWhen{When: p.parseExpr()}
			p.expectWord("THEN")
			w.Then = p.parseExpr()
			c.Whens = append(c.Whens, w)
		}
		if len(c.Whens) == 0 {
			p.failExpected("WHEN")
		}
		if p.acceptWord("ELSE") {
			c.Else = p.parseExpr()
		}
	})
	p.expectWord("END")
	return c
}

func (p *parser) parseQuantifier() Expr {
	t := p.next()
	p.node()
	q := &Quantifier{Kind: map[string]QuantifierKind{"ALL": QuantAll, "ANY": QuantAny, "NONE": QuantNone, "SINGLE": QuantSingle}[t.upper()], Pos: t.pos}
	p.next() // (
	p.grouped(func() {
		q.Variable, _ = p.parseName("variable")
		p.expectWord("IN")
		q.List = p.parseExpr()
		p.expectWord("WHERE")
		start := p.peek().pos.Offset
		q.Where = p.parseExpr()
		q.WhereText = strings.TrimSpace(p.src[start:p.toks[p.i-1].end])
	})
	p.expect(tokRParen, "')' to close "+t.upper()+"(…)")
	return q
}

func (p *parser) parseSubquery() Expr {
	t := p.next()
	p.node()
	s := &Subquery{Kind: SubqueryExists, Pos: t.pos}
	if t.upper() == "COUNT" {
		s.Kind = SubqueryCount
	}
	p.next() // {
	p.grouped(func() {
		p.acceptWord("MATCH")
		s.Pattern = p.parsePattern()
		if p.acceptWord("WHERE") {
			s.Where = p.parseExpr()
		}
		if p.acceptWord("HINT") {
			s.Hint = p.parseJoinNode()
		}
	})
	p.expect(tokRBrace, "'}' to close "+t.upper()+" { … }")
	return s
}

func (p *parser) parseMapLit() Expr {
	open := p.next()
	p.node()
	m := &MapLit{Entries: []*MapEntry{}, Pos: open.pos}
	p.grouped(func() {
		for !p.is(tokRBrace) {
			p.node()
			e := &MapEntry{Pos: p.peek().pos}
			if p.is(tokString) {
				e.Key = p.next().text
			} else {
				e.Key, _ = p.parseName("map key")
			}
			p.expect(tokColon, "':' after the map key")
			e.Value = p.parseExpr()
			m.Entries = append(m.Entries, e)
			if !p.accept(tokComma) {
				break
			}
		}
	})
	p.expect(tokRBrace, "'}' to close the map")
	return m
}

// parseParen parses a path pattern used as an expression, (a)-[:R]->(b), or
// a parenthesized expression. The pattern is tried first, and only when the
// closing parenthesis is followed by a relationship arrow.
func (p *parser) parseParen() Expr {
	if k := p.matchingParen(); k > 0 {
		if after := p.peekAt(k).kind; after == tokMinus || after == tokLt {
			if n, ok := p.attempt(rulePathPattern, func() any { return p.parsePathPatternExpr() }); ok {
				return n.(Expr)
			}
		}
	}
	p.next() // (
	var e Expr
	p.grouped(func() { e = p.parseExpr() })
	p.expect(tokRParen, "')' to close the parenthesis")
	return e
}

// matchingParen returns the token offset just past the ')' matching the '('
// at the current position, or 0 when it is unbalanced.
func (p *parser) matchingParen() int {
	depth := 0
	for k := 0; p.i+k < len(p.toks); k++ {
		switch p.toks[p.i+k].kind {
		case tokLParen:
			depth++
		case tokRParen:
			depth--
			if depth == 0 {
				return k + 1
			}
		case tokEOF:
			return 0
		}
	}
	return 0
}

func (p *parser) parsePathPatternExpr() Expr {
	start := p.peek()
	el := p.parseRelChain()
	p.node()
	return &PatternExpr{Element: el, Pos: start.pos}
}

// parseRelChain parses a node pattern followed by at least one relationship
// and node, in a fresh expression context.
func (p *parser) parseRelChain() *PatternElement {
	var el *PatternElement
	p.grouped(func() {
		p.node()
		el = &PatternElement{Nodes: []*NodePattern{p.parseNodePattern()}}
		if !p.is(tokMinus) && !p.is(tokLt) {
			p.failExpected("a relationship pattern")
		}
		for p.is(tokMinus) || p.is(tokLt) {
			el.Rels = append(el.Rels, p.parseRelPattern())
			el.Nodes = append(el.Nodes, p.parseNodePattern())
		}
	})
	return el
}

// parseBracket parses a list literal, a list comprehension or a pattern
// comprehension. A comprehension needs WHERE or '|': [x IN list] alone is a
// list holding one boolean, as in the dialect.
func (p *parser) parseBracket() Expr {
	open := p.peek()
	if k := p.peekAt(1).kind; k == tokWord || k == tokQuoted {
		if p.peekAt(2).upper() == "IN" {
			if n, ok := p.attempt(ruleListComprehension, func() any { return p.parseListComprehension() }); ok {
				return n.(Expr)
			}
		}
	}
	if k := p.peekAt(1).kind; k == tokLParen || ((k == tokWord || k == tokQuoted) && p.peekAt(2).kind == tokEq) {
		if n, ok := p.attempt(rulePatternComprehension, func() any { return p.parsePatternComprehension() }); ok {
			return n.(Expr)
		}
	}
	p.next() // [
	p.node()
	l := &ListLit{Items: []Expr{}, Pos: open.pos}
	p.grouped(func() {
		for !p.is(tokRBracket) {
			l.Items = append(l.Items, p.parseExpr())
			if !p.accept(tokComma) {
				break
			}
		}
	})
	p.expect(tokRBracket, "']' to close the list")
	return l
}

func (p *parser) parseListComprehension() any {
	open := p.next()
	p.node()
	c := &ListComprehension{Pos: open.pos}
	saved := p.ctx
	defer func() { p.ctx = saved }()
	p.ctx = exprContext{noPipe: true}
	c.Variable, _ = p.parseName("variable")
	p.expectWord("IN")
	c.List = p.parseExpr()
	if !p.isWord("WHERE") && !p.is(tokPipe) {
		p.failExpected("WHERE or '|'")
	}
	if p.acceptWord("WHERE") {
		c.Where = p.parseExpr()
	}
	if p.accept(tokPipe) {
		p.ctx = exprContext{}
		c.Map = p.parseExpr()
	}
	p.expect(tokRBracket, "']' to close the list comprehension")
	return Expr(c)
}

func (p *parser) parsePatternComprehension() any {
	open := p.next()
	p.node()
	c := &PatternComprehension{Pos: open.pos}
	saved := p.ctx
	defer func() { p.ctx = saved }()
	p.ctx = exprContext{noPipe: true}
	if !p.is(tokLParen) {
		c.Variable, _ = p.parseName("path variable")
		p.expect(tokEq, "'='")
	}
	c.Element = p.parseRelChain()
	if p.acceptWord("WHERE") {
		c.Where = p.parseExpr()
	}
	p.expect(tokPipe, "'|' in the pattern comprehension")
	p.ctx = exprContext{}
	c.Map = p.parseExpr()
	p.expect(tokRBracket, "']' to close the pattern comprehension")
	return Expr(c)
}
