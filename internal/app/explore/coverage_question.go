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

// QuestionTypes are the asset type names a question could name: each word
// and each run of two or three words joined by underscores, its last word
// made singular ("packages" is package, "rds clusters" is rds_cluster), and
// the types a common word stands for (questionSynonyms: "buckets" is
// s3_bucket, gcs_bucket and oci_bucket). Only a name the inventory holds
// counts, so the candidates need not all be types.
func QuestionTypes(question string) []string {
	words := questionWord.FindAllString(strings.ToLower(question), -1)
	var out []string
	add := func(t string) {
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	for n := 1; n <= 3; n++ {
		for i := 0; i+n <= len(words); i++ {
			run := slices.Clone(words[i : i+n])
			run[n-1] = singular(run[n-1])
			add(strings.Join(run, "_"))
			if n == 1 {
				for _, t := range questionSynonyms[run[0]] {
					add(t)
				}
			}
		}
	}
	return out
}

// questionSynonyms are the asset types a common singular word in a question
// stands for. A word standing for several types names them all, so a query
// that reaches any one of them is no substitution (TypeFilter.substituted).
var questionSynonyms = map[string][]string{
	"image":      {"container_image"},
	"bucket":     {"s3_bucket", "gcs_bucket", "oci_bucket"},
	"repo":       {"github_repo"},
	"repository": {"github_repo"},
	"lambda":     {"lambda_function"},
	"function":   {"lambda_function", "cloud_function"},
	"workflow":   {"github_workflow"},
	"pod":        {"k8s_pod"},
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
		if inventory[t] == 0 || graphschema.IsSentinelNodeType(t) || !assetTypeName.MatchString(t) || isOnDemandType(t) {
			continue // an on-demand type has its own note (readsOnDemand)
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
