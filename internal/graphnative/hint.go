package graphnative

// hint.go — the dialect join hints (MATCH … HINT (a JOIN r) JOIN b). A hint only
// orders the graph engine's joins, never what matches, so the native engine checks
// it as the graph engine's binder and planner do and then ignores it.

import (
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

// hintGraph is the query graph a hint must cover: its node and rel names in
// pattern order, and each rel's endpoint names.
type hintGraph struct {
	nodes, rels []string
	ends        map[string][2]string
}

// checkHint refuses a hint the graph engine refuses, with its message, in its order
// (measured): a disconnected pattern, a name that is not a node or rel
// pattern variable, an anonymous node or rel, a MULTI_JOIN over a non-rel,
// a node or rel the hint leaves out, and a JOIN of two sides that share no
// node.
func (b *binder) checkHint(h *cypher.JoinNode, parts []*cypher.PatternPart) {
	if components(parts) > 1 {
		fail(ClassRejected, "Binder exception: Join hint on disconnected match pattern is not supported.")
	}
	b.hintNames(h)
	g := hintGraph{ends: map[string][2]string{}}
	for _, pp := range parts {
		el := pp.Element
		for i, np := range el.Nodes {
			if np.Variable == "" || (i < len(el.Rels) && el.Rels[i].Variable == "") {
				fail(ClassRejected, "Binder exception: Cannot hint join order in a match patter with anonymous node or relationship.")
			}
			if !slices.Contains(g.nodes, np.Variable) {
				g.nodes = append(g.nodes, np.Variable)
			}
		}
		for i, rp := range el.Rels {
			g.rels = append(g.rels, rp.Variable)
			g.ends[rp.Variable] = [2]string{el.Nodes[i].Variable, el.Nodes[i+1].Variable}
		}
	}
	checkMultiJoins(h, g)
	var leaves []string
	hintLeaves(h, &leaves)
	for _, n := range append(slices.Clone(g.nodes), g.rels...) {
		if !slices.Contains(leaves, n) {
			fail(ClassRejected, "Binder exception: Cannot find %s in join hint.", n)
		}
	}
	g.joinNodes(h)
	if hasMultiJoin(h) {
		// the graph engine's planner fails every multi-way join hint this schema's
		// patterns allow (measured), as an engine error.
		fail(ClassRuntime, "unordered_map::at: key not found")
	}
}

// components counts the connected parts of a pattern: parts sharing a node
// variable are one.
func components(parts []*cypher.PatternPart) int {
	group := make([]int, len(parts))
	for i := range group {
		group[i] = i
	}
	find := func(i int) int {
		for group[i] != i {
			i = group[i]
		}
		return i
	}
	owner := map[string]int{}
	for i, pp := range parts {
		for _, np := range pp.Element.Nodes {
			if np.Variable == "" {
				continue
			}
			if j, ok := owner[np.Variable]; ok {
				group[find(i)] = find(j)
			} else {
				owner[np.Variable] = i
			}
		}
	}
	n := 0
	for i := range group {
		if find(i) == i {
			n++
		}
	}
	return n
}

// hintNames refuses a name that is not a node or rel pattern variable in
// scope.
func (b *binder) hintNames(h *cypher.JoinNode) {
	var names []string
	hintLeaves(h, &names)
	for _, n := range names {
		v, ok := b.sc.vars[n]
		varLength := ok && v.k == tRecRel && v.recLen == n+"._LENGTH"
		if !ok || (v.k != tNode && v.k != tRel && !varLength) {
			fail(ClassRejected, "Binder exception: Cannot bind %s to a node or relationship pattern", n)
		}
	}
}

func hintLeaves(h *cypher.JoinNode, out *[]string) {
	switch {
	case h.Name != "":
		*out = append(*out, h.Name)
	case h.MultiBase != nil:
		hintLeaves(h.MultiBase, out)
		*out = append(*out, h.MultiNames...)
	default:
		hintLeaves(h.JoinLeft, out)
		hintLeaves(h.JoinRight, out)
	}
}

func hasMultiJoin(h *cypher.JoinNode) bool {
	switch {
	case h.Name != "":
		return false
	case h.MultiBase != nil:
		return true
	}
	return hasMultiJoin(h.JoinLeft) || hasMultiJoin(h.JoinRight)
}

func checkMultiJoins(h *cypher.JoinNode, g hintGraph) {
	switch {
	case h.Name != "":
	case h.MultiBase != nil:
		checkMultiJoins(h.MultiBase, g)
		for _, n := range h.MultiNames {
			if !slices.Contains(g.rels, n) {
				fail(ClassRejected, "Binder exception: Cannot construct multi-way join because build side is not a relationship table.")
			}
		}
	default:
		checkMultiJoins(h.JoinLeft, g)
		checkMultiJoins(h.JoinRight, g)
	}
}

// joinNodes returns the nodes a hint subtree covers, refusing a JOIN whose
// sides share none, or that joins a node scan with itself (measured:
// Cannot resolve join condition between Scan(a) and Scan(a)).
func (g hintGraph) joinNodes(h *cypher.JoinNode) []string {
	switch {
	case h.Name != "":
		if ends, ok := g.ends[h.Name]; ok {
			return ends[:]
		}
		return []string{h.Name}
	case h.MultiBase != nil:
		out := g.joinNodes(h.MultiBase)
		for _, n := range h.MultiNames {
			ends := g.ends[n]
			out = append(out, ends[:]...)
		}
		return out
	}
	left, right := g.joinNodes(h.JoinLeft), g.joinNodes(h.JoinRight)
	shared := slices.ContainsFunc(left, func(n string) bool { return slices.Contains(right, n) })
	sameScan := h.JoinLeft.Name != "" && h.JoinLeft.Name == h.JoinRight.Name
	if !shared || sameScan {
		fail(ClassRejected, "Binder exception: Cannot resolve join condition between %s and %s.", scanName(h.JoinLeft), scanName(h.JoinRight))
	}
	return append(left, right...)
}

func scanName(h *cypher.JoinNode) string {
	var names []string
	hintLeaves(h, &names)
	return "Scan(" + strings.Join(names, ",") + ")"
}
