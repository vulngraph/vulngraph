package invariants

import (
	"strings"
)

// Propose is the heuristic's class for one value path, given every field the
// surface returns. It looks for a companion beside the value (a _known,
// _lower_bound, _complete or _unknown_reason sibling, or the object's own
// truncated/complete/unknown_reason) and proposes flagged on it; a value with
// none is proposed exact. A reviewer confirms or corrects it by deleting
// `proposed: true`.
func Propose(fields map[string]string, path string) Class {
	parent, leaf := splitLeaf(path)
	sib := func(name string) (string, bool) {
		p := name
		if parent != "" {
			p = parent + "." + name
		}
		_, ok := fields[p]
		return p, ok
	}
	dim := dimensionOf(path)
	for _, c := range []struct {
		suffix, mode string
	}{
		{"_known", ModeKnown},
		{"_lower_bound", ModeLowerBound},
		{"_complete", ModeComplete},
		{"_unknown_reason", ModeUnknownReason},
		{"_truncated", ModeLowerBound},
	} {
		if p, ok := sib(leaf + c.suffix); ok {
			return Class{Class: ClassFlagged, Companion: p, Mode: c.mode, Dimension: dim, Proposed: true}
		}
	}
	for _, c := range []struct {
		name, mode string
	}{
		{"truncated", ModeLowerBound},
		{"lower_bound", ModeLowerBound},
		{"complete", ModeComplete},
		{"unknown_reason", ModeUnknownReason},
	} {
		if p, ok := sib(c.name); ok && p != path {
			return Class{Class: ClassFlagged, Companion: p, Mode: c.mode, Dimension: dim, Proposed: true}
		}
	}
	return Class{Class: ClassExact, Dimension: dim, Proposed: true}
}

func splitLeaf(path string) (parent, leaf string) {
	i := strings.LastIndex(path, ".")
	if i < 0 {
		return "", strings.TrimSuffix(path, "[*]")
	}
	return path[:i], strings.TrimSuffix(path[i+1:], "[*]")
}

// dimensionOf names the degraded input a value most likely depends on.
func dimensionOf(path string) string {
	p := strings.ToLower(path)
	for _, d := range []struct{ word, dim string }{
		{"blast", "graph"},
		{"reach", "graph"},
		{"path", "graph"},
		{"package", "inventory"},
		{"inventory", "inventory"},
		{"advisor", "advisory"},
		{"cve", "advisory"},
		{"vuln", "advisory"},
		{"decision", "decisions"},
		{"queue", "decisions"},
		{"verdict", "decisions"},
		{"scan", "scan"},
	} {
		if strings.Contains(p, d.word) {
			return d.dim
		}
	}
	return "collection"
}
