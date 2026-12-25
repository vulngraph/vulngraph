package cypherlint

import (
	"fmt"
	"strings"
	"unicode"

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

// labelHint is the hint for an unknown node label. A resource type written as
// a label (Ec2Instance, S3Bucket, Role, Pod) is the type filter on the label
// that holds it; otherwise the closest queryable label, or all of them.
func labelHint(s string) string {
	queryable := "queryable labels: " + strings.Join(graphschema.QueryableNodeLabels(), ", ")
	snake := snakeCase(s)
	for _, name := range graphschema.QueryableNodeLabels() {
		n, _ := graphschema.NodeLabelByName(name)
		for _, t := range n.AssetTypes {
			if t == snake || strings.HasSuffix(t, "_"+snake) {
				return fmt.Sprintf("an asset type is not a label: write (n:%s {type: '%s'}); %s", graphschema.CypherLabel(name), t, queryable)
			}
		}
	}
	if hint := didYouMean(s, graphschema.QueryableNodeLabels(), ""); hint != "" {
		return hint
	}
	if strings.Contains(snake, "_") {
		// Every resource type without a label of its own is an Asset.
		return fmt.Sprintf("an asset type is not a label: write (n:Asset {type: '%s'}) if that type exists "+
			"(MATCH (n:Asset) RETURN DISTINCT n.type lists them); %s", snake, queryable)
	}
	return queryable
}

// snakeCase turns a label-style name into an asset type: Ec2Instance is
// ec2_instance, IAMRole iam_role, S3Bucket s3_bucket.
func snakeCase(s string) string {
	r := []rune(s)
	var b strings.Builder
	for i, c := range r {
		if i > 0 && unicode.IsUpper(c) {
			prev := r[i-1]
			nextLower := i+1 < len(r) && unicode.IsLower(r[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				b.WriteByte('_')
			}
		}
		b.WriteRune(unicode.ToLower(c))
	}
	return b.String()
}

// relsBetweenHint names the loaded relationships that run src→dst, either
// end "" for any label, so a wrong guess is corrected by the next call.
func relsBetweenHint(src, dst string) string {
	var fits []string
	for _, r := range graphschema.LoadedRels() {
		if (src == "" || r.From == src) && (dst == "" || r.To == dst) {
			fits = append(fits, fmt.Sprintf("%s (%s→%s)", r.Name, r.From, r.To))
		}
	}
	switch {
	case len(fits) == 0:
		return fmt.Sprintf("no loaded relationship runs %s→%s; see get_graph_schema", labelOrAny(src), labelOrAny(dst))
	case src == "" && dst == "":
		return "loaded relationships: " + strings.Join(fits, ", ")
	}
	return fmt.Sprintf("relationships %s→%s: %s", labelOrAny(src), labelOrAny(dst), strings.Join(fits, ", "))
}

func labelOrAny(l string) string {
	if l == "" {
		return "any"
	}
	return l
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
