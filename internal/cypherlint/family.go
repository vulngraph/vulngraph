package cypherlint

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// EmptyResultHints explains an empty result of q the schema can explain: a
// relationship it names has siblings for other endpoint labels (RunsImage is
// the Kubernetes pod's image; an ECS service's is RunsImageAsset), so the
// query may have asked for the wrong one. Each hint names the siblings with
// their FROM→TO. Nil when q names no such relationship.
func EmptyResultHints(q string) []string {
	toks, ok := lex(q)
	if !ok {
		return nil
	}
	var hints []string
	seen := map[string]bool{}
	for _, c := range parseChains(toks) {
		for _, r := range c.rels {
			used := map[string]bool{}
			for _, t := range r.types {
				if canon, ok := canonRel(t.text); ok {
					used[canon] = true
				}
			}
			for name := range used {
				if seen[name] {
					continue
				}
				seen[name] = true
				if h := familyHint(name, used); h != "" {
					hints = append(hints, h)
				}
			}
		}
	}
	return hints
}

// familyHint names the loaded siblings of rel the pattern did not already use.
func familyHint(rel string, used map[string]bool) string {
	r, ok := graphschema.RelByName(rel)
	if !ok {
		return ""
	}
	var sibs []string
	for _, o := range graphschema.LoadedRels() {
		if o.Name != rel && !used[o.Name] && sameFamily(rel, o.Name) {
			sibs = append(sibs, fmt.Sprintf("%s (%s→%s)", o.Name, o.From, o.To))
		}
	}
	if len(sibs) == 0 {
		return ""
	}
	return fmt.Sprintf("%s runs %s→%s; the same relationship for other endpoints is %s: if the pattern's nodes are not %s→%s, use that one (or an alternation such as [:%s|%s])",
		rel, r.From, r.To, strings.Join(sibs, ", "), r.From, r.To, rel, firstName(sibs))
}

func firstName(sibs []string) string {
	name, _, _ := strings.Cut(sibs[0], " ")
	return name
}

// sameFamily reports whether two rel names are one relationship declared for
// different endpoint labels: one extends the other at a word boundary
// (RunsImage, RunsImageAsset) or both are one stem plus a label name
// (DefinedInAsset, DefinedInIamRole).
func sameFamily(a, b string) bool {
	if extendsAtWord(a, b) || extendsAtWord(b, a) {
		return true
	}
	sa, sb := stripLabelSuffix(a), stripLabelSuffix(b)
	return sa != a && sa == sb
}

func extendsAtWord(long, short string) bool {
	return len(long) > len(short) && strings.HasPrefix(long, short) && unicode.IsUpper(rune(long[len(short)]))
}

// stripLabelSuffix removes a trailing node label name from a rel name.
func stripLabelSuffix(rel string) string {
	for _, n := range graphschema.NodeLabels {
		if s, ok := strings.CutSuffix(rel, n.Name); ok && s != "" {
			return s
		}
	}
	return rel
}
