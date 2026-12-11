package cypher

import (
	"strconv"
	"strings"
)

func (p *parser) parsePattern() []*PatternPart {
	parts := []*PatternPart{p.parsePatternPart()}
	for p.accept(tokComma) {
		parts = append(parts, p.parsePatternPart())
	}
	return parts
}

// parsePatternPart parses [var =] element, where the element may be wrapped
// in shortestPath(…) or allShortestPaths(…).
func (p *parser) parsePatternPart() *PatternPart {
	p.node()
	part := &PatternPart{Pos: p.peek().pos}
	if p.isNameStart() && p.peekAt(1).kind == tokEq {
		part.Variable, _ = p.parseName("path variable")
		p.i++
	}
	if t := p.peek(); t.kind == tokWord && p.peekAt(1).kind == tokLParen {
		switch strings.ToLower(t.text) {
		case "shortestpath":
			part.Shortest = PathShortest
		case "allshortestpaths":
			part.Shortest = PathAllShortestPaths
		default:
			p.failExpected("'(' to start a node pattern")
		}
		p.i += 2
		part.Element = p.parsePatternElement()
		p.expect(tokRParen, "')' to close "+t.text+"(…)")
		return part
	}
	part.Element = p.parsePatternElement()
	return part
}

func (p *parser) parsePatternElement() *PatternElement {
	p.enter()
	defer p.leave()
	if p.is(tokLParen) && p.peekAt(1).kind == tokLParen {
		p.i++
		el := p.parsePatternElement()
		p.expect(tokRParen, "')' to close the parenthesized pattern")
		return el
	}
	p.node()
	el := &PatternElement{Nodes: []*NodePattern{p.parseNodePattern()}}
	for p.is(tokMinus) || p.is(tokLt) {
		el.Rels = append(el.Rels, p.parseRelPattern())
		el.Nodes = append(el.Nodes, p.parseNodePattern())
	}
	return el
}

func (p *parser) parseNodePattern() *NodePattern {
	open := p.expect(tokLParen, "'(' to start a node pattern")
	p.element()
	n := &NodePattern{Pos: open.pos}
	if p.is(tokWord) || p.is(tokQuoted) {
		n.Variable, _ = p.parseName("node variable")
	}
	if p.is(tokColon) {
		n.Labels = p.parseLabels(true)
	}
	if p.is(tokLBrace) {
		n.Properties = p.parsePropertyMap()
	}
	p.expect(tokRParen, "')' to close the node pattern")
	return n
}

// parseLabels parses :A|B, :A|:B or :A:B. Node labels accept all three, as
// the dialect's grammar does; rel types and label checks accept the | forms, except
// where '|' ends the expression (p.ctx.noPipe).
func (p *parser) parseLabels(allowColonChain bool) []string {
	p.expect(tokColon, "':'")
	name, _ := p.parseName("label")
	labels := []string{name}
	for {
		switch {
		case p.is(tokPipe) && !p.ctx.noPipe:
			p.i++
			p.accept(tokColon)
		case allowColonChain && p.is(tokColon):
			p.i++
		default:
			return labels
		}
		name, _ := p.parseName("label")
		labels = append(labels, name)
	}
}

func (p *parser) parseRelPattern() *RelPattern {
	p.element()
	r := &RelPattern{Pos: p.peek().pos, Direction: DirectionBoth}
	left := p.accept(tokLt)
	p.expect(tokMinus, "'-' in the relationship pattern")
	if p.is(tokLBracket) {
		p.parseRelDetail(r)
	}
	p.expect(tokMinus, "'-' to close the relationship pattern")
	right := p.accept(tokGt)
	switch {
	case left && right:
		p.fail(p.toks[p.i-1], CodeUnsupported, "a relationship pattern cannot point both ways",
			"use -[…]- to match either direction")
	case left:
		r.Direction = DirectionIn
	case right:
		r.Direction = DirectionOut
	}
	return r
}

func (p *parser) parseRelDetail(r *RelPattern) {
	p.next() // [
	if p.is(tokWord) || p.is(tokQuoted) {
		r.Variable, _ = p.parseName("relationship variable")
	}
	if p.is(tokColon) {
		r.Types = p.parseLabels(false)
	}
	if p.is(tokStar) {
		r.Recursive = p.parseRecursive()
	}
	if p.is(tokLBrace) {
		r.Properties = p.parsePropertyMap()
	}
	p.expect(tokRBracket, "']' to close the relationship pattern")
}

// parseRecursive parses * [kind] [range] [(r, n | WHERE … | {…}, {…})].
func (p *parser) parseRecursive() *Recursive {
	p.next() // *
	p.node()
	rec := &Recursive{}
	switch {
	case p.acceptWord("SHORTEST"):
		rec.Kind = RecursiveShortest
	case p.acceptWord("TRAIL"):
		rec.Kind = RecursiveTrail
	case p.acceptWord("ACYCLIC"):
		rec.Kind = RecursiveAcyclic
	case p.isWord("WSHORTEST"):
		rec.Kind = RecursiveWShortest
		rec.WeightProperty = p.parseWeight()
	case p.acceptWord("ALL"):
		switch {
		case p.acceptWord("SHORTEST"):
			rec.Kind = RecursiveAllShortest
		case p.isWord("WSHORTEST"):
			rec.Kind = RecursiveAllWShortest
			rec.WeightProperty = p.parseWeight()
		default:
			p.failExpected("SHORTEST or WSHORTEST after ALL")
		}
	}
	switch {
	case p.is(tokInt):
		n := p.parseBound()
		rec.Min = &n
		if p.accept(tokDotDot) {
			if p.is(tokInt) {
				m := p.parseBound()
				rec.Max = &m
			}
		} else {
			rec.Max = &n
		}
	case p.accept(tokDotDot):
		if p.is(tokInt) {
			m := p.parseBound()
			rec.Max = &m
		}
	}
	if p.is(tokLParen) {
		rec.Filter = p.parseRecursiveFilter()
	}
	return rec
}

func (p *parser) parseWeight() string {
	p.next() // WSHORTEST
	p.expect(tokLParen, "'(' after WSHORTEST")
	name, _ := p.parseName("weight property")
	p.expect(tokRParen, "')' after the weight property")
	return name
}

func (p *parser) parseBound() int64 {
	t := p.next()
	n, err := strconv.ParseInt(t.text, 10, 64)
	if err != nil {
		p.fail(t, CodeInvalidNumber, "hop bound "+t.text+" is out of range", "")
	}
	return n
}

func (p *parser) parseRecursiveFilter() *RecursiveFilter {
	p.next() // (
	p.node()
	f := &RecursiveFilter{}
	f.RelVariable, _ = p.parseName("relationship variable")
	p.expect(tokComma, "',' between the relationship and node variables")
	f.NodeVariable, _ = p.parseName("node variable")
	if p.accept(tokPipe) {
		if p.isWord("WHERE") {
			p.i++
			saved := p.ctx
			p.ctx = exprContext{noPipe: true}
			f.Where = p.parseExpr()
			p.ctx = saved
			if p.accept(tokPipe) {
				f.RelProjection, f.NodeProjection = p.parseRecursiveProjections()
			}
		} else {
			f.RelProjection, f.NodeProjection = p.parseRecursiveProjections()
		}
	}
	p.expect(tokRParen, "')' to close the recursive filter")
	return f
}

func (p *parser) parseRecursiveProjections() (*ProjectionItems, *ProjectionItems) {
	rel := p.parseBracedItems()
	p.expect(tokComma, "',' between the relationship and node projections")
	return rel, p.parseBracedItems()
}

func (p *parser) parseBracedItems() *ProjectionItems {
	p.expect(tokLBrace, "'{' to start a projection")
	p.node()
	items := &ProjectionItems{}
	if !p.is(tokRBrace) {
		p.grouped(func() { items = p.parseProjectionItems() })
	}
	p.expect(tokRBrace, "'}' to close the projection")
	return items
}

// parsePropertyMap parses {key: expr, …} in a node or relationship pattern.
func (p *parser) parsePropertyMap() []*MapEntry {
	p.next() // {
	entries := []*MapEntry{}
	p.grouped(func() {
		for !p.is(tokRBrace) {
			p.node()
			e := &MapEntry{}
			e.Key, e.Pos = p.parseName("property name")
			p.expect(tokColon, "':' after the property name")
			e.Value = p.parseExpr()
			entries = append(entries, e)
			if !p.accept(tokComma) {
				break
			}
		}
	})
	p.expect(tokRBrace, "'}' to close the properties")
	return entries
}
