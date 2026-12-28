package explore

import (
	"regexp"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

var questionWord = regexp.MustCompile(`[a-z0-9]+`)

// NLCoverage is the type filter an NL answer's coverage caveat reads: the
// generated query's (CoverageTypes) with the question's own type names, so a
// query that answers with another type says so. The Explore page's Ask AI
// (POST /api/graph/nl) and MCP graph_query both use it.
func NLCoverage(question, cypher string) TypeFilter {
	f := CoverageTypes(cypher)
	f.Asked = QuestionTypes(question)
	return f
}

// QuestionTypes are the asset type names a question could name: each run of
// two or three words joined by underscores, its last word made singular
// ("rds clusters" is rds_cluster). Only a name the inventory holds counts,
// so the candidates need not all be types.
func QuestionTypes(question string) []string {
	words := questionWord.FindAllString(strings.ToLower(question), -1)
	var out []string
	for n := 2; n <= 3; n++ {
		for i := 0; i+n <= len(words); i++ {
			run := slices.Clone(words[i : i+n])
			run[n-1] = singular(run[n-1])
			if t := strings.Join(run, "_"); !slices.Contains(out, t) {
				out = append(out, t)
			}
		}
	}
	return out
}

// singular is a plural English noun's singular, for the regular forms asset
// type names use (clusters, policies, buckets, addresses).
func singular(w string) string {
	switch {
	case strings.HasSuffix(w, "ies") && len(w) > 3:
		return strings.TrimSuffix(w, "ies") + "y"
	case strings.HasSuffix(w, "sses"), strings.HasSuffix(w, "xes"):
		return w[:len(w)-2]
	case strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss"):
		return strings.TrimSuffix(w, "s")
	}
	return w
}

// substituted are the asked types the inventory holds when the query filters
// on types and reaches none of them, by a filter or its own label: it
// answered with another type ("rds clusters" counted as rds_instance). A
// query that reaches one asked type is no substitution, though it reaches the
// others without naming them (a question about instances behind load
// balancers, filtered on load_balancer); one that filters on no type
// (label-only, id-seeded) is left alone.
func (f TypeFilter) substituted(resolved []string, inventory map[string]int) []string {
	if len(f.Types) == 0 && len(f.Patterns) == 0 {
		return nil
	}
	var asked []string
	for _, t := range f.Asked {
		if inventory[t] == 0 || graphschema.IsSentinelNodeType(t) || !assetTypeName.MatchString(t) {
			continue
		}
		if slices.Contains(resolved, t) {
			return nil
		}
		if l := graphschema.LabelForAssetType(t); l != graphschema.NodeAsset && slices.Contains(f.labels, l) {
			return nil
		}
		asked = append(asked, t)
	}
	return asked
}
