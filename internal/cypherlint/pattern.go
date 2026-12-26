package cypherlint

import "strings"

// name is an identifier as written in the query: a label, rel type, variable,
// map key or property.
type name struct {
	text   string
	pos    int
	quoted bool
}

// mapEntry is one key of a {key: value} property map in a pattern.
type mapEntry struct {
	key   name
	value token // first token of the value
}

type nodePat struct {
	v      string
	labels []name
	props  []mapEntry
}

type relPat struct {
	v           string
	types       []name
	props       []mapEntry
	left, right bool // written <- and -> respectively
	varLen      bool // a *min..max range: each hop's endpoints are not the pattern's
}

// chain is one path pattern: nodes[i] -rels[i]- nodes[i+1].
type chain struct {
	nodes []nodePat
	rels  []relPat
}

func identAt(toks []token, i int) (name, bool) {
	if i < len(toks) && (toks[i].kind == tokIdent || toks[i].kind == tokQuoted) {
		return name{toks[i].text, toks[i].pos, toks[i].kind == tokQuoted}, true
	}
	return name{}, false
}

func punctAt(toks []token, i int, p string) bool { return i < len(toks) && toks[i].is(p) }

// parseNames reads `:A|B` or `:A:B` after the opening colon at i. It returns
// the index after the last name.
func parseNames(toks []token, i int) ([]name, int, bool) {
	var out []name
	for punctAt(toks, i, ":") || (len(out) > 0 && punctAt(toks, i, "|")) {
		i++
		if punctAt(toks, i, ":") { // `|:B`
			i++
		}
		n, ok := identAt(toks, i)
		if !ok {
			return nil, i, false
		}
		out = append(out, n)
		i++
	}
	return out, i, true
}

// parseMap reads a {key: value, ...} map whose '{' is at i, returning the
// index after its '}'.
func parseMap(toks []token, i int) ([]mapEntry, int, bool) {
	i++
	var out []mapEntry
	for !punctAt(toks, i, "}") {
		key, ok := identAt(toks, i)
		if !ok || !punctAt(toks, i+1, ":") {
			return nil, i, false
		}
		i += 2
		if i >= len(toks) {
			return nil, i, false
		}
		entry := mapEntry{key: key, value: toks[i]}
		depth := 0
		for ; i < len(toks); i++ {
			t := toks[i]
			if depth == 0 && (t.is(",") || t.is("}")) {
				break
			}
			switch {
			case t.is("(") || t.is("[") || t.is("{"):
				depth++
			case t.is(")") || t.is("]") || t.is("}"):
				depth--
			}
		}
		if i >= len(toks) {
			return nil, i, false
		}
		out = append(out, entry)
		if toks[i].is(",") {
			i++
		}
	}
	return out, i + 1, true
}

// parseNode reads a node pattern whose '(' is at i.
func parseNode(toks []token, i int) (nodePat, int, bool) {
	var n nodePat
	i++
	if v, ok := identAt(toks, i); ok {
		n.v = v.text
		i++
	}
	var ok bool
	if punctAt(toks, i, ":") {
		if n.labels, i, ok = parseNames(toks, i); !ok {
			return n, i, false
		}
	}
	if punctAt(toks, i, "{") {
		if n.props, i, ok = parseMap(toks, i); !ok {
			return n, i, false
		}
	}
	if !punctAt(toks, i, ")") {
		return n, i, false
	}
	return n, i + 1, true
}

// parseRel reads a relationship pattern starting at i: <-[...]-, -[...]->,
// -[...]-, or the bracketless --, -->, <--.
func parseRel(toks []token, i int) (relPat, int, bool) {
	var r relPat
	if punctAt(toks, i, "<") {
		r.left = true
		i++
	}
	if !punctAt(toks, i, "-") {
		return r, i, false
	}
	i++
	if punctAt(toks, i, "[") {
		i++
		if v, ok := identAt(toks, i); ok {
			r.v = v.text
			i++
		}
		var ok bool
		if punctAt(toks, i, ":") {
			if r.types, i, ok = parseNames(toks, i); !ok {
				return r, i, false
			}
		}
		for i < len(toks) && !toks[i].is("{") && !toks[i].is("]") { // *1..3 range
			if toks[i].is("*") {
				r.varLen = true
			}
			i++
		}
		if punctAt(toks, i, "{") {
			if r.props, i, ok = parseMap(toks, i); !ok {
				return r, i, false
			}
		}
		if !punctAt(toks, i, "]") {
			return r, i, false
		}
		i++
	}
	if !punctAt(toks, i, "-") {
		return r, i, false
	}
	i++
	if punctAt(toks, i, ">") {
		r.right = true
		i++
	}
	return r, i, true
}

// parseChains finds every path pattern in toks. A '(' that does not open a
// node pattern (a function call, a parenthesised expression) is skipped.
func parseChains(toks []token) []chain {
	var out []chain
	for i := 0; i < len(toks); {
		if !toks[i].is("(") {
			i++
			continue
		}
		n, next, ok := parseNode(toks, i)
		if !ok {
			i++
			continue
		}
		c := chain{nodes: []nodePat{n}}
		for {
			r, afterRel, ok := parseRel(toks, next)
			if !ok || !punctAt(toks, afterRel, "(") {
				break
			}
			m, afterNode, ok := parseNode(toks, afterRel)
			if !ok {
				break
			}
			c.rels = append(c.rels, r)
			c.nodes = append(c.nodes, m)
			next = afterNode
		}
		out = append(out, c)
		i = next
	}
	return out
}

// bindings maps each pattern variable to the single label (node) or rel types
// it is bound to. A variable with conflicting bindings, or one also introduced
// by AS or a list comprehension, is ambiguous and dropped: the linter stays
// silent about anything it cannot resolve.
type bindings struct {
	node map[string]string
	rel  map[string][]string
}

func bind(toks []token, chains []chain) bindings {
	nodeSets := map[string]map[string]bool{}
	relSets := map[string]map[string]bool{}
	add := func(m map[string]map[string]bool, v, key string) {
		if m[v] == nil {
			m[v] = map[string]bool{}
		}
		m[v][key] = true
	}
	for _, c := range chains {
		for _, n := range c.nodes {
			if n.v == "" || len(n.labels) == 0 {
				continue
			}
			key := ""
			if len(n.labels) == 1 {
				key, _ = canonLabel(n.labels[0].text)
			}
			add(nodeSets, n.v, key) // "" marks an unresolvable binding
		}
		for _, r := range c.rels {
			if r.v == "" || len(r.types) == 0 {
				continue
			}
			var names []string
			for _, t := range r.types {
				canon, ok := canonRel(t.text)
				if !ok {
					names = nil
					break
				}
				names = append(names, canon)
			}
			add(relSets, r.v, strings.Join(names, "|"))
		}
	}
	ambiguous := map[string]bool{}
	for i, t := range toks {
		if t.kind == tokIdent && strings.EqualFold(t.text, "AS") && i+1 < len(toks) {
			ambiguous[toks[i+1].text] = true
		}
		if t.kind == tokIdent && strings.EqualFold(t.text, "IN") && i > 0 {
			ambiguous[toks[i-1].text] = true
		}
	}
	b := bindings{node: map[string]string{}, rel: map[string][]string{}}
	for v, set := range nodeSets {
		if len(set) == 1 && !set[""] && relSets[v] == nil && !ambiguous[v] {
			for l := range set {
				b.node[v] = l
			}
		}
	}
	for v, set := range relSets {
		if len(set) == 1 && !set[""] && nodeSets[v] == nil && !ambiguous[v] {
			for types := range set {
				b.rel[v] = strings.Split(types, "|")
			}
		}
	}
	return b
}

// nodeLabel resolves a node pattern's label from its own single label or its
// variable's binding; "" when unknown.
func (b bindings) nodeLabel(n nodePat) string {
	if len(n.labels) == 1 {
		canon, _ := canonLabel(n.labels[0].text)
		return canon
	}
	if len(n.labels) == 0 && n.v != "" {
		return b.node[n.v]
	}
	return ""
}
