// Package cypherlint checks a Cypher query against the graph schema registry
// (internal/graphschema) before it reaches the engine: unknown labels, rels and
// properties, unloaded rels, reversed edges, an unescaped reserved label, the
// package-inventory labels run_cypher rejects, and flags compared to booleans.
//
// It is best-effort and errs towards silence: a check fires only when the
// pattern pins down what it checks (an explicit label, or a variable bound to
// exactly one). It is advice for the caller, never a security control — the
// read-only guard is graphquery.IsReadOnly, which Validate also applies.
package cypherlint

import (
	"fmt"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/internal/cypher"
	"github.com/vulngraph/vulngraph/internal/graphquery"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// Issue codes. They are stable: clients may switch on them.
const (
	CodeEmptyQuery         = "empty_query"
	CodeNotReadOnly        = "not_read_only"
	CodeUnterminated       = "unterminated_literal"
	CodeUnknownLabel       = "unknown_label"
	CodeUnknownRel         = "unknown_rel"
	CodeUnloadedRel        = "unloaded_rel"
	CodeWrongDirection     = "wrong_direction"
	CodeEndpointMismatch   = "endpoint_mismatch"
	CodeUnknownProperty    = "unknown_property"
	CodeReservedLabel      = "reserved_label_unquoted"
	CodeOnDemandOnly       = "on_demand_only"
	CodeFlagComparedToBool = "flag_compared_to_bool"
	// CodeUnboundParameter is a $name the query references: caller-supplied
	// Cypher carries no parameter values, so the run refuses it (400).
	CodeUnboundParameter = "unbound_parameter"
)

// Issue is one problem found in a query. Pos is a byte offset; Line and Col
// are 1-based.
type Issue struct {
	Pos     int
	Line    int
	Col     int
	Code    string
	Message string
	Hint    string
}

// Result is the outcome of Validate: OK when no issue was found.
type Result struct {
	OK     bool
	Errors []Issue
}

// onDemandNames are the label and rels graphstore rejects in caller Cypher:
// package inventory is served from ClickHouse, not the resident graph.
var onDemandNames = []string{graphschema.NodePackage, "RunsPackage", "DependsOn"}

// Validate applies the read-only guard and the schema checks. It never runs
// the query.
func Validate(q string) Result {
	if strings.TrimSpace(q) == "" {
		return Result{Errors: []Issue{{Line: 1, Col: 1, Code: CodeEmptyQuery, Message: "query is empty"}}}
	}
	var issues []Issue
	if !graphquery.IsReadOnly(q) {
		msg := "only a single read-only query (MATCH/OPTIONAL MATCH/WITH/UNWIND/RETURN) is permitted"
		if kw := graphquery.Forbidden(q); kw != "" {
			msg = fmt.Sprintf("keyword %q is not permitted: only read-only queries can run", kw)
		}
		issues = append(issues, Issue{Line: 1, Col: 1, Code: CodeNotReadOnly, Message: msg,
			Hint: "drop write clauses, comments and extra statements; the graph is read-only"})
	}
	// The run refuses a referenced parameter, so validation does too.
	if msg := cypher.UnboundParameters(q); msg != "" {
		issues = append(issues, Issue{Line: 1, Col: 1, Code: CodeUnboundParameter, Message: msg,
			Hint: "write each value into the query as a literal"})
	}
	issues = append(issues, Lint(q)...)
	return Result{OK: len(issues) == 0, Errors: issues}
}

// Lint returns the schema issues in q, ordered by position.
func Lint(q string) []Issue {
	toks, ok := lex(q)
	l := linter{q: q}
	if !ok {
		pos := len(q)
		if len(toks) > 0 {
			pos = toks[len(toks)-1].pos
		}
		l.add(pos, CodeUnterminated, "a string, backtick identifier or block comment is not closed", "close the literal")
	}
	chains := parseChains(toks)
	b := bind(toks, chains)
	l.onDemand(toks)
	for _, c := range chains {
		l.chain(c, b)
	}
	l.propertyReads(toks, b)
	sort.SliceStable(l.issues, func(i, j int) bool { return l.issues[i].Pos < l.issues[j].Pos })
	return l.issues
}

// Summary renders issues as one line each, for error messages.
func Summary(issues []Issue) string {
	lines := make([]string, 0, len(issues))
	for _, is := range issues {
		s := fmt.Sprintf("line %d col %d: %s", is.Line, is.Col, is.Message)
		if is.Hint != "" {
			s += " (" + is.Hint + ")"
		}
		lines = append(lines, s)
	}
	return strings.Join(lines, "; ")
}

type linter struct {
	q      string
	issues []Issue
}

func (l *linter) add(pos int, code, msg, hint string) {
	line, col := lineCol(l.q, pos)
	l.issues = append(l.issues, Issue{Pos: pos, Line: line, Col: col, Code: code, Message: msg, Hint: hint})
}

func isOnDemand(n string) bool {
	for _, o := range onDemandNames {
		if strings.EqualFold(n, o) {
			return true
		}
	}
	return false
}

// onDemand mirrors graphstore's rejection exactly: any :Name or |Name token.
func (l *linter) onDemand(toks []token) {
	for i := 1; i < len(toks); i++ {
		t := toks[i]
		if (t.kind == tokIdent || t.kind == tokQuoted) && (toks[i-1].is(":") || toks[i-1].is("|")) && isOnDemand(t.text) {
			l.add(t.pos, CodeOnDemandOnly, fmt.Sprintf("%s is not queryable through Cypher: package inventory is served on demand", t.text),
				"use a package named query or the structured graph query/expand API")
		}
	}
}

func (l *linter) chain(c chain, b bindings) {
	for _, n := range c.nodes {
		for _, lb := range n.labels {
			l.label(lb)
		}
		l.mapKeys(n.props, nodeProps(b.nodeLabel(n)), b.nodeLabel(n))
	}
	for i, r := range c.rels {
		src, dst := b.nodeLabel(c.nodes[i]), b.nodeLabel(c.nodes[i+1])
		if r.left && !r.right {
			src, dst = dst, src
		}
		known := true
		for _, t := range r.types {
			if !l.relType(t, src, dst) {
				known = false
			}
		}
		if len(r.types) == 1 {
			if canon, ok := canonRel(r.types[0].text); ok {
				l.mapKeys(r.props, relProps(canon), canon)
			}
		}
		if known && len(r.types) > 0 {
			l.direction(r, b.nodeLabel(c.nodes[i]), b.nodeLabel(c.nodes[i+1]))
		}
	}
}

// label checks one node label; it reports nothing for the on-demand label,
// which onDemand already reported.
func (l *linter) label(lb name) {
	if isOnDemand(lb.text) {
		return
	}
	canon, ok := canonLabel(lb.text)
	if !ok {
		l.add(lb.pos, CodeUnknownLabel, fmt.Sprintf("node label %q does not exist", lb.text), labelHint(lb.text))
		return
	}
	if n, _ := graphschema.NodeLabelByName(canon); n.Reserved && !lb.quoted {
		l.add(lb.pos, CodeReservedLabel, fmt.Sprintf("%s is a reserved word and fails to parse unescaped", canon),
			"write it backtick-escaped: "+graphschema.CypherLabel(canon))
	}
}

// relType checks one rel type and reports whether it is known and loaded.
// src and dst are the pattern's endpoint labels in arrow order ("" when not
// pinned): an unknown type is answered with the closest name and the loaded
// relationships between those endpoints.
func (l *linter) relType(t name, src, dst string) bool {
	if isOnDemand(t.text) {
		return false
	}
	canon, ok := canonRel(t.text)
	if !ok {
		hint := relsBetweenHint(src, dst)
		if close := didYouMean(t.text, loadedRelNames(), ""); close != "" {
			hint = close + " " + hint
		}
		l.add(t.pos, CodeUnknownRel, fmt.Sprintf("relationship type %q does not exist", t.text), hint)
		return false
	}
	r, _ := graphschema.RelByName(canon)
	if !r.Loaded {
		hint := "it is not loaded into the graph, so it matches nothing"
		if r.DropReason != "" {
			hint = "not loaded: " + r.DropReason
		}
		l.add(t.pos, CodeUnloadedRel, fmt.Sprintf("relationship %s is not traversable: it returns zero rows", canon), hint)
		return false
	}
	return true
}

// direction checks a directed rel against its tables' FROM/TO labels when
// both endpoint labels are known. In an alternation where some types fit, each
// type that does not is a branch that matches nothing, and is reported on its
// own; a variable-length alternation is exempt, since a member may fit only
// an intermediate hop.
func (l *linter) direction(r relPat, leftLabel, rightLabel string) {
	if r.left == r.right || leftLabel == "" || rightLabel == "" {
		return
	}
	src, dst := leftLabel, rightLabel
	if r.left {
		src, dst = rightLabel, leftLabel
	}
	reversed := true
	var dead []name
	for _, t := range r.types {
		rel, _ := graphschema.RelByName(mustCanonRel(t.text))
		if rel.From == src && rel.To == dst {
			continue
		}
		dead = append(dead, t)
		if rel.From != dst || rel.To != src {
			reversed = false
		}
	}
	if len(dead) == 0 {
		return
	}
	if len(dead) < len(r.types) {
		if r.varLen {
			return
		}
		for _, t := range dead {
			rel, _ := graphschema.RelByName(mustCanonRel(t.text))
			l.add(t.pos, CodeEndpointMismatch, fmt.Sprintf("%s runs %s→%s, not %s→%s, so this branch of the alternation matches nothing",
				rel.Name, rel.From, rel.To, src, dst), fmt.Sprintf("drop it, or relax the %s label so it can bind", rel.To))
		}
		return
	}
	pos := r.types[0].pos
	names := make([]string, 0, len(r.types))
	for _, t := range r.types {
		names = append(names, mustCanonRel(t.text))
	}
	if reversed {
		l.add(pos, CodeWrongDirection, fmt.Sprintf("%s runs the other way: it is declared %s→%s, used %s→%s",
			strings.Join(names, "|"), dst, src, src, dst), "reverse the arrow")
		return
	}
	var fits []string
	for _, rel := range graphschema.LoadedRels() {
		if rel.From == src && rel.To == dst {
			fits = append(fits, rel.Name)
		}
	}
	hint := fmt.Sprintf("no loaded relationship runs %s→%s", src, dst)
	if len(fits) > 0 {
		hint = fmt.Sprintf("relationships from %s to %s: %s", src, dst, strings.Join(fits, ", "))
	}
	l.add(pos, CodeEndpointMismatch, fmt.Sprintf("%s does not connect %s→%s, so the pattern matches nothing",
		strings.Join(names, "|"), src, dst), hint)
}

// mapKeys checks the keys of a pattern's property map against owner's props.
func (l *linter) mapKeys(entries []mapEntry, props []graphschema.Prop, owner string) {
	if owner == "" {
		return
	}
	for _, e := range entries {
		l.property(e.key, props, owner, isBoolLiteral(e.value))
	}
}

// property checks one property name against owner's props. boolCompared is
// true when the property is compared to true or false.
func (l *linter) property(p name, props []graphschema.Prop, owner string, boolCompared bool) {
	if strings.HasPrefix(p.text, "_") {
		return
	}
	for _, prop := range props {
		if strings.EqualFold(prop.Name, p.text) {
			if boolCompared && prop.Type == graphschema.PropFlag {
				l.add(p.pos, CodeFlagComparedToBool, fmt.Sprintf("%s.%s is an INT32 flag, not a boolean", owner, prop.Name),
					"flags are INT32: use = 1 (yes) or = 0 (no)")
			}
			return
		}
	}
	names := make([]string, 0, len(props))
	for _, prop := range props {
		names = append(names, prop.Name)
	}
	all := owner + " properties: " + strings.Join(names, ", ")
	hint := all
	if close := didYouMean(p.text, names, ""); close != "" {
		hint = close + " " + all
	}
	l.add(p.pos, CodeUnknownProperty, fmt.Sprintf("%s has no property %q", owner, p.text), hint)
}

// propertyReads checks every v.prop where v is bound to one label or to known
// rel types. A rel variable over several types needs the property on any one.
func (l *linter) propertyReads(toks []token, b bindings) {
	for i := 0; i+2 < len(toks); i++ {
		v := toks[i]
		if v.kind != tokIdent || !toks[i+1].is(".") || (i > 0 && toks[i-1].is(".")) {
			continue
		}
		p, ok := identAt(toks, i+2)
		if !ok || punctAt(toks, i+3, "(") {
			continue
		}
		boolCompared := comparedToBool(toks, i, i+2)
		if label, ok := b.node[v.text]; ok {
			l.property(p, nodeProps(label), label, boolCompared)
			continue
		}
		if types, ok := b.rel[v.text]; ok {
			var props []graphschema.Prop
			for _, t := range types {
				props = append(props, relProps(t)...)
			}
			l.property(p, props, strings.Join(types, "|"), boolCompared)
		}
	}
}

func isBoolLiteral(t token) bool {
	return t.kind == tokIdent && (strings.EqualFold(t.text, "true") || strings.EqualFold(t.text, "false"))
}

// comparedToBool reports whether the property read spanning toks[start..end]
// sits on one side of an = or <> whose other side is true/false.
func comparedToBool(toks []token, start, end int) bool {
	after := end + 1
	if punctAt(toks, after, "=") && after+1 < len(toks) && isBoolLiteral(toks[after+1]) {
		return true
	}
	if punctAt(toks, after, "<") && punctAt(toks, after+1, ">") && after+2 < len(toks) && isBoolLiteral(toks[after+2]) {
		return true
	}
	if start >= 2 && toks[start-1].is("=") && isBoolLiteral(toks[start-2]) {
		return true
	}
	return start >= 3 && toks[start-1].is(">") && toks[start-2].is("<") && isBoolLiteral(toks[start-3])
}
