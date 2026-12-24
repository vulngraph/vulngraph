package explore

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// queryFilter is a condition a question can state, and the identifiers of
// the query language that apply it: node properties and rel tables from the
// graphschema registry, or a quoted literal. terms match whole words in the
// question; evidence matches whole identifiers in the query, so exposed_secret
// is not exposed and internet_gateway is not 'internet'. One evidence entry
// may name several space-separated identifiers, which apply the filter only
// together.
type queryFilter struct {
	name     string
	terms    *regexp.Regexp
	evidence []string
	hint     string // how to apply the filter, when the query language hides it
}

// Phrases that name a thing rather than state a filter: an exposed secret is a
// credential node, an internet gateway a resource type, and a public
// repository discloses source (it is not exposure).
var nonFilterPhrases = regexp.MustCompile(`(?i)\bexposed[ _-]secrets?\b|\binternet[ _-]gateways?\b|\bpublic[ _-]repo(s|sitory|sitories)?\b`)

var exposureFilter = queryFilter{name: "internet exposure",
	terms:    regexp.MustCompile(`(?i)\b(internet\w*|expos\w*|public\w*)`),
	evidence: []string{"exposed", "public", "ExposedToInternet", "ExposedToInternetK8sWorkload", "'internet'"}}

// confirmedQuestion asks for confirmed exposure only, the one question the
// exposed flag answers whole.
var confirmedQuestion = regexp.MustCompile(`(?i)\bconfirm\w*`)

func quoted(vals []string) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = "'" + v + "'"
	}
	return out
}

// adminFilter: admin is applied by an Identity Center permission set's
// grants_admin or GrantsAdmin edge, or by an IAM role's or user's is_admin read
// with admin_known: is_admin alone reads an unknown principal's 0 as "not
// admin". admin_unless_scp applies no admin filter: it is admin unconfirmed.
var adminFilter = queryFilter{name: "admin",
	terms:    regexp.MustCompile(`(?i)\badmin\w*`),
	evidence: []string{"grants_admin", "GrantsAdmin", "admin_known is_admin"},
	hint: "an IAM role or user is admin where admin_known = 1 AND is_admin = 1, an Identity Center permission set where grants_admin = 1 or by its GrantsAdmin edge; " +
		"admin_unless_scp = 1 is admin unconfirmed (its SCPs were not read), never admin"}

// Question terms are word stems: internet-accessible, exposures and publicly
// all state the exposure filter, and unencrypted the encryption one.
var queryFilters = []queryFilter{
	exposureFilter,
	{name: "world-open ingress (0.0.0.0/0)",
		terms:    regexp.MustCompile(`(?i)0\.0\.0\.0|::/0|\bworld[ -]open\b|\bopen to the world\b`),
		evidence: quoted(graphschema.WorldOpenExposureVias),
		hint: "no edge runs from a security group to the internet: a rule open to every address is the ExposedToInternet edge of the asset it admits, " +
			"with via IN " + graphschema.WorldOpenViaList()},
	{name: "known exploited (KEV)",
		terms:    regexp.MustCompile(`(?i)\b(kev|exploited)\b`),
		evidence: []string{"has_kev"}},
	{name: "encryption",
		terms:    regexp.MustCompile(`(?i)\b(un)?encrypt\w*`),
		evidence: []string{"encrypted"}},
	adminFilter,
}

// UnappliedFilter is a filter the question states that the query does not
// apply, with how to apply it when the query language hides that.
type UnappliedFilter struct {
	Name string
	Hint string
}

// UnappliedFilters names each filter the question states that filterText does
// not apply. filterText is the filtering part of a Cypher query
// (CypherFilterText) or a spec's JSON, whose traversal edge types are its only
// filter. It is a deterministic check, independent of what a model says it did.
func UnappliedFilters(question, filterText string) []UnappliedFilter {
	q := filterQuestion(question)
	tokens := queryTokens(filterText)
	var out []UnappliedFilter
	for _, f := range queryFilters {
		if !f.terms.MatchString(q) || slices.ContainsFunc(f.evidence, func(e string) bool { return allTokens(tokens, e) }) {
			continue
		}
		out = append(out, UnappliedFilter{Name: f.name, Hint: f.hint})
	}
	return out
}

// allTokens reports whether every space-separated identifier of an evidence
// entry is in tokens.
func allTokens(tokens map[string]bool, evidence string) bool {
	for _, e := range strings.Fields(evidence) {
		if !tokens[e] {
			return false
		}
	}
	return true
}

// ConfirmedOnlyExposure reports an exposure question whose query filters on
// the exposed flag: exposed is 1 only for CONFIRMED exposure, so every
// possible-tier asset is left out of an answer about internet exposure.
func ConfirmedOnlyExposure(question, filterText string) bool {
	q := filterQuestion(question)
	return exposureFilter.terms.MatchString(q) && !confirmedQuestion.MatchString(q) && queryTokens(filterText)["exposed"]
}

// filterQuestion drops the phrases that name a thing rather than state a filter.
func filterQuestion(question string) string {
	return nonFilterPhrases.ReplaceAllString(question, " ")
}

// cypherClause splits a Cypher query at its clause keywords.
var cypherClause = regexp.MustCompile(`(?i)(?:^|[^.\w])(optional\s+match|match|where|return|with|order\s+by|skip|limit|unwind)\b`)

// CypherFilterText is the part of a Cypher query that filters: its top-level
// MATCH patterns (labels, property maps, rel types) and WHERE conditions. A
// name in RETURN, WITH, ORDER BY or LIMIT selects or sorts; it filters
// nothing, and neither does a subquery block inside a projection. Comments are
// dropped and literals masked before the clauses are found, so neither a
// comment nor a string can open a clause; a literal inside a kept clause (the
// 'internet' node) is put back.
func CypherFilterText(query string) string {
	masked, literals := maskCypher(query)
	depth := nestingDepths(masked)
	var cuts [][]int
	// Group 1 is the keyword itself; the match may begin one byte earlier, on
	// the character that shows it is not part of a property name (n.where).
	for _, m := range cypherClause.FindAllStringSubmatchIndex(masked, -1) {
		if c := m[2:4]; depth[c[0]] == 0 {
			cuts = append(cuts, c)
		}
	}
	var b strings.Builder
	for i, c := range cuts {
		end := len(masked)
		if i+1 < len(cuts) {
			end = cuts[i+1][0]
		}
		switch kw := strings.ToLower(strings.Join(strings.Fields(masked[c[0]:c[1]]), " ")); kw {
		case "match", "optional match", "where":
			b.WriteString(masked[c[1]:end])
			b.WriteByte(' ')
		}
	}
	return unmaskCypher(b.String(), literals)
}

// maskCypher drops comments (// to the end of the line, /* */) and replaces
// each string literal ('…', "…") and backtick-quoted name with a placeholder
// that holds no letter, keyword or bracket, returning what each placeholder
// stands for: a literal as written, a quoted name as the bare name.
func maskCypher(query string) (string, []string) {
	var b strings.Builder
	var literals []string
	for i := 0; i < len(query); {
		switch {
		case strings.HasPrefix(query[i:], "//"):
			nl := strings.IndexByte(query[i:], '\n')
			if nl < 0 {
				return b.String(), literals
			}
			i += nl
		case strings.HasPrefix(query[i:], "/*"):
			stop := strings.Index(query[i+2:], "*/")
			if stop < 0 {
				return b.String(), literals
			}
			i += stop + 4
			b.WriteByte(' ')
		case query[i] == '\'' || query[i] == '"' || query[i] == '`':
			n := quotedLen(query[i:])
			lit := query[i : i+n]
			if query[i] == '`' {
				lit = strings.Trim(lit, "`")
			}
			fmt.Fprintf(&b, "\x01%d\x02", len(literals))
			literals = append(literals, lit)
			i += n
		case query[i] == '\x01' || query[i] == '\x02':
			// The placeholder delimiters never come from the query: a raw one
			// would be read back as a placeholder.
			b.WriteByte(' ')
			i++
		default:
			b.WriteByte(query[i])
			i++
		}
	}
	return b.String(), literals
}

// quotedLen is the length of the quoted run s starts with, its closing quote
// included: a backslash escapes the next byte and a doubled quote is one quote.
// An unclosed quote runs to the end.
func quotedLen(s string) int {
	q := s[0]
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == '\\' && q != '`':
			i++
		case s[i] == q && i+1 < len(s) && s[i+1] == q:
			i++
		case s[i] == q:
			return i + 1
		}
	}
	return len(s)
}

var cypherPlaceholder = regexp.MustCompile("\x01([0-9]+)\x02")

func unmaskCypher(s string, literals []string) string {
	return cypherPlaceholder.ReplaceAllStringFunc(s, func(m string) string {
		n, err := strconv.Atoi(m[1 : len(m)-1])
		if err != nil || n < 0 || n >= len(literals) {
			return " "
		}
		return literals[n]
	})
}

// nestingDepths is the bracket depth ((), [] and {}) at each byte of a masked
// query: a clause keyword counts only at depth 0, so EXISTS { MATCH … } inside
// a projection stays part of the projection.
func nestingDepths(masked string) []int {
	depth := make([]int, len(masked)+1)
	d := 0
	for i := 0; i < len(masked); i++ {
		depth[i] = d
		switch masked[i] {
		case '(', '[', '{':
			d++
		case ')', ']', '}':
			if d > 0 {
				d--
			}
		}
	}
	depth[len(masked)] = d
	return depth
}

// queryToken is one identifier or quoted literal of a query or spec.
var queryToken = regexp.MustCompile(`'[^']*'|"[^"]*"|[A-Za-z_][A-Za-z0-9_]*`)

// queryTokens is the set of whole identifiers and literals in query. A JSON
// string ("ExposedToInternet" in a spec) counts as the identifier it holds.
func queryTokens(query string) map[string]bool {
	out := map[string]bool{}
	for _, t := range queryToken.FindAllString(query, -1) {
		if strings.HasPrefix(t, `"`) {
			t = strings.Trim(t, `"`)
		}
		out[t] = true
	}
	return out
}
