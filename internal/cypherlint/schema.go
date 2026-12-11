package cypherlint

import (
	"strings"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// The graph engine resolves table names case-insensitively, so a label or rel type
// written in another case is the same table, not an unknown one.

func canonLabel(s string) (string, bool) {
	for _, n := range graphschema.NodeLabels {
		if strings.EqualFold(n.Name, s) {
			return n.Name, true
		}
	}
	return "", false
}

func canonRel(s string) (string, bool) {
	for _, r := range graphschema.Rels {
		if strings.EqualFold(r.Name, s) {
			return r.Name, true
		}
	}
	return "", false
}

// mustCanonRel is canonRel for a name already known to resolve.
func mustCanonRel(s string) string {
	canon, _ := canonRel(s)
	return canon
}

func nodeProps(label string) []graphschema.Prop {
	n, _ := graphschema.NodeLabelByName(label)
	return n.Props
}

func relProps(rel string) []graphschema.Prop {
	r, _ := graphschema.RelByName(rel)
	return r.Props
}

func loadedRelNames() []string {
	loaded := graphschema.LoadedRels()
	out := make([]string, 0, len(loaded))
	for _, r := range loaded {
		out = append(out, r.Name)
	}
	return out
}

// didYouMean suggests the closest candidate within a small edit distance, or
// returns fallback when none is close.
func didYouMean(s string, candidates []string, fallback string) string {
	best, bestDist := "", -1
	for _, c := range candidates {
		d := editDistance(strings.ToLower(s), strings.ToLower(c))
		if bestDist < 0 || d < bestDist {
			best, bestDist = c, d
		}
	}
	if best != "" && (bestDist <= 2 || bestDist*3 <= len(best)) {
		return "did you mean " + best + "?"
	}
	return fallback
}

// editDistance is the Levenshtein distance between a and b.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}
