package explore

import (
	"regexp"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// TypeFilter is what a query's text says about the asset types it reads, for
// the graph-coverage caveat: literal types, patterns resolved against the
// inventory's types (CONTAINS, STARTS WITH, ENDS WITH, =~), and the type
// filters neither form reads. An opaque filter gets the generic caveat, never
// silence: a 0 for a type the load rule prunes would read as "none in the
// estate".
type TypeFilter struct {
	Types    []string
	Patterns []TypePattern
	Opaque   []string
	// Asked are the asset type names a natural-language question names
	// (QuestionTypes). One the inventory holds that the query does not
	// filter on is a substituted type: the answer is flagged and the asked
	// type compared too.
	Asked []string
	// whole are the types the query's own filter keeps whole in the graph,
	// left out when a pattern resolves to them.
	whole []string
	// labels are the node labels the query's text matches on.
	labels []string
}

// TypePattern is one non-literal type comparison: Op is CONTAINS, STARTS
// WITH, ENDS WITH or =~, Value its literal, lower-cased when the query
// lowered the type.
type TypePattern struct {
	Op    string
	Value string
	re    *regexp.Regexp
}

// Empty reports whether the filter names no type at all.
func (f TypeFilter) Empty() bool {
	return len(f.Types) == 0 && len(f.Patterns) == 0 && len(f.Opaque) == 0
}

// Matches reports whether an asset type satisfies the pattern.
func (p TypePattern) Matches(assetType string) bool {
	switch p.Op {
	case "CONTAINS":
		return strings.Contains(assetType, p.Value)
	case "STARTS WITH":
		return strings.HasPrefix(assetType, p.Value)
	case "ENDS WITH":
		return strings.HasSuffix(assetType, p.Value)
	case "=~":
		return p.re != nil && p.re.MatchString(assetType)
	}
	return false
}

func (p TypePattern) String() string { return "type " + p.Op + " '" + p.Value + "'" }

var (
	// typeComparison is a comparison on a type property, the property
	// optionally wrapped in a case or trim function: a.type CONTAINS 'x',
	// toLower(a.type) STARTS WITH 'x', a.type =~ 'x.*'. A leading NOT is
	// captured so a negated comparison is read as opaque.
	typeComparison = regexp.MustCompile(`(?i)(\bNOT\s+)?(?:\b(toLower|toUpper|lower|upper|trim)\s*\(\s*)?\b[A-Za-z_]\w*\.type\b\s*\)?\s*(CONTAINS|STARTS\s+WITH|ENDS\s+WITH|=~|=)\s*(?:'([^']*)'|"([^"]*)")`)
	// typeReference is any filter on a type property the literal and pattern
	// forms leave unread: <>, a parameter, a function of the type.
	typeReference = regexp.MustCompile(`(?i)(?:\(\s*\b[A-Za-z_]\w*\.type\b\s*\)|\b[A-Za-z_]\w*\.type\b)\s*(?:<>|!=|=~|=|<|>|CONTAINS|STARTS\s+WITH|ENDS\s+WITH|IN\b)`)
	spaces        = regexp.MustCompile(`\s+`)
	nodeLabel     = regexp.MustCompile(`:\s*([A-Za-z_]\w*)`)
	questionWord  = regexp.MustCompile(`[a-z0-9]+`)
)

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

// substituted are the asked types the inventory holds that the query neither
// filters on nor matches by its own label. Only a query that filters on some
// type can have swapped one: a label-only or id-seeded query is left alone.
func (f TypeFilter) substituted(resolved []string, inventory map[string]int) []string {
	if len(f.Types) == 0 && len(f.Patterns) == 0 {
		return nil
	}
	var out []string
	for _, t := range f.Asked {
		if inventory[t] == 0 || slices.Contains(resolved, t) || graphschema.IsSentinelNodeType(t) || !assetTypeName.MatchString(t) {
			continue
		}
		if l := graphschema.LabelForAssetType(t); l != graphschema.NodeAsset && slices.Contains(f.labels, l) {
			continue
		}
		out = append(out, t)
	}
	return out
}

// typePatterns reads the non-literal type comparisons in a query's text, and
// the type filters it cannot read. A plain a.type = 'x' is left to the
// literal reader; a case-folded equality is a literal of the lower-cased
// value, since asset types are lower case.
func typePatterns(text string) (literals []string, patterns []TypePattern, opaque []string) {
	addOpaque := func(s string) {
		s = strings.TrimSpace(spaces.ReplaceAllString(s, " "))
		if !slices.Contains(opaque, s) {
			opaque = append(opaque, s)
		}
	}
	for _, m := range typeComparison.FindAllStringSubmatch(text, -1) {
		negated, fn, op := m[1] != "", strings.ToLower(m[2]), strings.ToUpper(spaces.ReplaceAllString(m[3], " "))
		value := m[4] + m[5]
		if negated || fn == "toupper" || fn == "upper" {
			// A negated filter reads every other type; an upper-cased type
			// matches no lower-case name.
			addOpaque(m[0])
			continue
		}
		if fn != "" {
			value = strings.ToLower(value)
		}
		p := TypePattern{Op: op, Value: value}
		switch op {
		case "=":
			if fn != "" {
				literals = append(literals, value)
			}
			continue // a plain equality is the literal reader's
		case "=~":
			// Cypher's =~ matches the whole string. A pattern Go's engine does
			// not compile is unread, never dropped.
			re, err := regexp.Compile(`^(?:` + value + `)$`)
			if err != nil {
				addOpaque(m[0])
				continue
			}
			p.re = re
		}
		patterns = append(patterns, p)
	}
	// Whatever type filter is left once the read forms are taken out is one
	// the check cannot follow.
	rest := typeComparison.ReplaceAllString(text, " ")
	rest = typeLiteral.ReplaceAllString(rest, " ")
	rest = typeInList.ReplaceAllString(rest, " ")
	for _, m := range typeReference.FindAllString(rest, -1) {
		addOpaque(m)
	}
	return literals, patterns, opaque
}
