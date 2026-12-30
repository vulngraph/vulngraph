package explore

import (
	"regexp"
	"slices"
	"sort"
	"strings"
)

// TypeFilter is what a query's text says about the asset types it reads, for
// the graph-coverage caveat: literal types, patterns resolved against the
// inventory's types (CONTAINS, STARTS WITH, ENDS WITH, =~), and the type
// references neither form reads. An opaque reference gets the generic
// caveat, never silence: a 0 for a type the load rule prunes would read as
// "none in the estate".
type TypeFilter struct {
	Types    []string
	Patterns []TypePattern
	Opaque   []string
	// Asked are the asset type names a natural-language question names
	// (QuestionTypes). When the query filters on types and reaches none of
	// the asked ones the inventory holds, the answer is flagged as a
	// substitution and the asked types compared too.
	Asked []string
	// Mentioned are the types the question mentions by a single word or a
	// synonym (QuestionMentions): they say what the answer is about
	// (packages, Kubernetes), never that it substituted a type.
	Mentioned []string
	// Structured: the answer is a structured traversal spec's, not Cypher's,
	// and a spec serves the package inventory on demand, so naming packages
	// is no gap there.
	Structured bool
	// whole are the types the query's own filter keeps whole in the graph,
	// left out when a pattern resolves to them.
	whole []string
	// labels are the node labels the query's text matches on.
	labels []string
}

// TypePattern is one non-literal type comparison: Op is CONTAINS, STARTS
// WITH, ENDS WITH or =~, Value its literal, unescaped (and lower-cased when
// the query folded the type's case, except a regex, which is compiled
// case-insensitive instead).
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

// cypherString is a Cypher string literal, its escapes kept for
// unescapeCypher.
const cypherString = `(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")`

var (
	// typeAccess spells a type property read other than x.type: x.`type`,
	// x['type'] and x["type"]; typeTypes rewrites them to x.type first.
	typeAccess = regexp.MustCompile("(\\b[A-Za-z_]\\w*)\\s*(?:\\.\\s*`type`|\\[\\s*'type'\\s*\\]|\\[\\s*\"type\"\\s*\\])")
	// typeComparison is a comparison on a type property, the property
	// optionally wrapped in a case or trim function: a.type = 'x', a.type
	// CONTAINS 'x', toLower(a.type) STARTS WITH 'x', a.type =~ 'x.*'. A
	// leading NOT is captured so a negated comparison is read as opaque.
	typeComparison = regexp.MustCompile(`(?i)(\bNOT\s+)?(?:\b(toLower|toUpper|lower|upper|trim|ltrim|rtrim)\s*\(\s*)?\b[A-Za-z_]\w*\.type\b\s*\)?\s*(CONTAINS|STARTS\s+WITH|ENDS\s+WITH|=~|=)\s*` + cypherString)
	// typeLiteral is a map literal on the type: {type: 'x'}.
	typeLiteral = regexp.MustCompile(`(?i)([{,]\s*)type\s*:\s*['"]([a-z0-9_]+)['"]`)
	// typeInList is a type IN ['x', 'y'] list; a leading NOT is captured.
	typeInList = regexp.MustCompile(`(?i)(\bNOT\s+)?\b[A-Za-z_]\w*\.type\s+IN\s*\[([^\]]*)\]`)
	typeWord   = regexp.MustCompile(`['"]([a-z0-9_]+)['"]`)
	// typeRef is any read of a type property left once the recognised
	// comparisons are taken out: x.type, or a map key type: with a non-literal
	// value.
	typeRef = regexp.MustCompile(`(?i)\b[A-Za-z_]\w*\.type\b|[{,]\s*type\s*:`)
	// negatedGroup opens NOT ( … ); caseExpr is a CASE … END expression.
	negatedGroup = regexp.MustCompile(`(?i)\bNOT\s*\(`)
	caseExpr     = regexp.MustCompile(`(?is)\bCASE\b.*?\bEND\b`)
	// projection opens a clause that shapes the result (RETURN, ORDER BY);
	// projectionEnd ends it. bareTypeItem is one of its items that is a type
	// read and nothing else.
	projection    = regexp.MustCompile(`(?i)\b(?:RETURN|ORDER\s+BY)\b`)
	projectionEnd = regexp.MustCompile(`(?i)\b(?:OPTIONAL\s+MATCH|MATCH|WITH|UNWIND|CALL|UNION|ORDER\s+BY|SKIP|LIMIT)\b`)
	distinctWord  = regexp.MustCompile(`(?i)^\s*DISTINCT\b`)
	bareTypeItem  = regexp.MustCompile(`(?i)^\s*[A-Za-z_]\w*\.type\s*(?:AS\s+\w+\s*)?(?:ASC|DESC|ASCENDING|DESCENDING)?\s*$`)
	spaces        = regexp.MustCompile(`\s+`)
	nodePattern   = regexp.MustCompile(`\(\s*(?:[A-Za-z_]\w*\s*)?:\s*[A-Za-z_]\w*(?:\s*(?:\||:)\s*:?\s*[A-Za-z_]\w*)*`)
	nodeLabel     = regexp.MustCompile(`[:|]\s*:?\s*([A-Za-z_]\w*)`)
)

func skipWSAndComments(s string) string {
	for len(s) > 0 {
		switch {
		case s[0] == ' ' || s[0] == '\t' || s[0] == '\r' || s[0] == '\n':
			s = s[1:]
		case strings.HasPrefix(s, "//"):
			end := strings.IndexByte(s, '\n')
			if end < 0 {
				return ""
			}
			s = s[end+1:]
		case strings.HasPrefix(s, "/*"):
			end := strings.Index(s[2:], "*/")
			if end < 0 {
				return ""
			}
			s = s[end+4:]
		default:
			return s
		}
	}
	return ""
}

// Normalize only quoted variables in node patterns and property accesses.
// Strings and quoted property names must retain their original meaning.
func normalizeQuotedVariables(text string) string {
	var b strings.Builder
	for i := 0; i < len(text); {
		switch {
		case strings.HasPrefix(text[i:], "//"):
			end := strings.IndexByte(text[i:], '\n')
			if end < 0 {
				b.WriteByte(' ')
				return b.String()
			}
			b.WriteByte(' ')
			i += end
		case strings.HasPrefix(text[i:], "/*"):
			end := strings.Index(text[i+2:], "*/")
			if end < 0 {
				b.WriteByte(' ')
				return b.String()
			}
			end += i + 4
			b.WriteByte(' ')
			i = end
		case text[i] == '\'' || text[i] == '"' || text[i] == '`':
			end := i + quotedLen(text[i:])
			before := strings.TrimRight(b.String(), " \t\r\n")
			after := skipWSAndComments(text[end:])
			if text[i] == '`' && !strings.HasSuffix(before, ".") &&
				(strings.HasPrefix(after, ".") || strings.HasPrefix(after, "[") || (strings.HasSuffix(before, "(") && strings.HasPrefix(after, ":"))) {
				b.WriteString("coverage_var")
			} else {
				b.WriteString(text[i:end])
			}
			i = end
		default:
			b.WriteByte(text[i])
			i++
		}
	}
	return b.String()
}

// matchedNodeLabels reads node patterns, not relationship types or text in literals.
func matchedNodeLabels(text string) []string {
	text = normalizeQuotedVariables(text)
	masked, quoted := maskCypher(text)
	for i, value := range quoted {
		if strings.HasPrefix(value, "'") || strings.HasPrefix(value, `"`) {
			quoted[i] = " "
		}
	}
	text = unmaskCypher(masked, quoted)
	var labels []string
	for _, pattern := range nodePattern.FindAllString(text, -1) {
		for _, m := range nodeLabel.FindAllStringSubmatch(pattern, -1) {
			if !slices.Contains(labels, m[1]) {
				labels = append(labels, m[1])
			}
		}
	}
	return labels
}

// typeAnalysis is what typeTypes reads from a query's text.
type typeAnalysis struct {
	literals []string // first occurrence order
	patterns []TypePattern
	opaque   []string
}

// typeTypes reads every type property reference in a query's text. A
// recognised comparison (a literal, an IN list, a pattern) is read; a negated
// one (NOT …, NOT (…), <>) reads every other type, and any other reference
// (WITH a.type AS t, coalesce or substring of it, a CASE on it, a
// parameter, a comprehension or subquery in RETURN) is one the check cannot
// follow: both are opaque. A bare RETURN or ORDER BY item (a.type, a.type AS
// t) only shapes the result, so beside a read filter it adds nothing; with
// none, the answer spans every type and is opaque too.
func typeTypes(text string) typeAnalysis {
	text = normalizeQuotedVariables(text)
	text = typeAccess.ReplaceAllString(text, "$1.type")
	var out typeAnalysis
	addOpaque := func(s string) {
		s = strings.TrimSpace(spaces.ReplaceAllString(s, " "))
		if len(s) > 80 {
			s = s[:80] + "…"
		}
		if !slices.Contains(out.opaque, s) {
			out.opaque = append(out.opaque, s)
		}
	}
	buf := []byte(text)
	blank := func(start, end int) {
		for i := start; i < end; i++ {
			buf[i] = ' '
		}
	}
	// Negated groups and CASE expressions on the type are opaque whole, so
	// no literal inside one is read as a filter.
	for _, loc := range negatedGroup.FindAllStringIndex(string(buf), -1) {
		end := closingParen(buf, loc[1]-1)
		if group := string(buf[loc[0]:end]); typeRef.MatchString(group) {
			addOpaque(group)
			blank(loc[0], end)
		}
	}
	for _, loc := range caseExpr.FindAllStringIndex(string(buf), -1) {
		if expr := string(buf[loc[0]:loc[1]]); typeRef.MatchString(expr) {
			addOpaque(expr)
			blank(loc[0], loc[1])
		}
	}
	type hit struct {
		at  int
		typ string
	}
	var hits []hit
	for _, m := range typeComparison.FindAllStringSubmatchIndex(string(buf), -1) {
		src := string(buf)
		whole := src[m[0]:m[1]]
		negated := m[2] >= 0
		fn := ""
		if m[4] >= 0 {
			fn = strings.ToLower(src[m[4]:m[5]])
		}
		op := strings.ToUpper(spaces.ReplaceAllString(src[m[6]:m[7]], " "))
		var raw string
		if m[8] >= 0 {
			raw = src[m[8]:m[9]]
		} else {
			raw = src[m[10]:m[11]]
		}
		blank(m[0], m[1])
		if negated {
			addOpaque(whole)
			continue
		}
		value := unescapeCypher(raw)
		folded := fn == "tolower" || fn == "toupper" || fn == "lower" || fn == "upper"
		switch op {
		case "=":
			hits = append(hits, hit{m[0], strings.ToLower(value)})
		case "=~":
			// Cypher's =~ matches the whole string. A folded type is matched
			// case-insensitively, never by lower-casing the pattern, whose
			// escape classes (\D, \S) a lower-casing would change. A pattern
			// Go's engine does not compile is unread, never dropped.
			flags := ""
			if folded {
				flags = "(?i)"
			}
			re, err := regexp.Compile(flags + `^(?:` + value + `)$`)
			if err != nil {
				addOpaque(whole)
				continue
			}
			out.patterns = append(out.patterns, TypePattern{Op: op, Value: value, re: re})
		default:
			if folded {
				value = strings.ToLower(value)
			}
			out.patterns = append(out.patterns, TypePattern{Op: op, Value: value})
		}
	}
	for _, m := range typeInList.FindAllStringSubmatchIndex(string(buf), -1) {
		src := string(buf)
		whole, list := src[m[0]:m[1]], src[m[4]:m[5]]
		blank(m[0], m[1])
		if m[2] >= 0 {
			addOpaque(whole)
			continue
		}
		for _, w := range typeWord.FindAllStringSubmatch(list, -1) {
			hits = append(hits, hit{m[0], strings.ToLower(w[1])})
		}
	}
	for _, m := range typeLiteral.FindAllStringSubmatchIndex(string(buf), -1) {
		hits = append(hits, hit{m[0], strings.ToLower(string(buf[m[4]:m[5]]))})
		blank(m[3], m[1]) // the separator stays, so a following key still reads
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].at < hits[j].at })
	for _, h := range hits {
		if !slices.Contains(out.literals, h.typ) {
			out.literals = append(out.literals, h.typ)
		}
	}
	read := len(out.literals) > 0 || len(out.patterns) > 0
	rest := string(buf)
	bare := bareProjectionItems(rest)
	for _, loc := range typeRef.FindAllStringIndex(rest, -1) {
		if read && inSpans(bare, loc[0]) {
			continue
		}
		// buf is used for locating unread references, but recognized comparisons
		// were blanked in it. Use the unblanked text at the same offsets.
		addOpaque(text[loc[0]:min(len(text), loc[1]+30)])
	}
	return out
}

// closingParen is the index past the parenthesis matching the one at open,
// or the end of buf when it is not closed.
func closingParen(buf []byte, open int) int {
	depth := 0
	for i := open; i < len(buf); i++ {
		switch buf[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return len(buf)
}

// bareProjectionItems are the [start, end) ranges of the RETURN and ORDER BY
// items in text that are a type read and nothing else (a.type, a.type AS t,
// a.type DESC). A reference anywhere else in those clauses (inside a list or
// pattern comprehension, a count {} subquery, a function) can filter, so it
// is no bare item and is checked.
func bareProjectionItems(text string) [][2]int {
	var out [][2]int
	for _, loc := range projection.FindAllStringIndex(text, -1) {
		start := loc[1]
		if d := distinctWord.FindStringIndex(text[start:]); d != nil {
			start += d[1]
		}
		end := len(text)
		if next := projectionEnd.FindStringIndex(text[start:]); next != nil {
			end = start + next[0]
		}
		for _, item := range topLevelItems(text, start, end) {
			if bareTypeItem.MatchString(text[item[0]:item[1]]) {
				out = append(out, item)
			}
		}
	}
	return out
}

// topLevelItems splits text[start:end] at the commas outside brackets.
func topLevelItems(text string, start, end int) [][2]int {
	var out [][2]int
	depth, from := 0, start
	for i := start; i < end; i++ {
		switch text[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, [2]int{from, i})
				from = i + 1
			}
		}
	}
	return append(out, [2]int{from, end})
}

func inSpans(spans [][2]int, at int) bool {
	return slices.ContainsFunc(spans, func(s [2]int) bool { return at >= s[0] && at < s[1] })
}

// unescapeCypher is a Cypher string literal's value: \\, \', \", \n, \t, \r,
// \b, \f and \uXXXX are read; any other escape keeps its backslash, as a
// regex escape (\d, \.) written once.
func unescapeCypher(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch c := s[i]; c {
		case '\\', '\'', '"':
			b.WriteByte(c)
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'u':
			if i+4 < len(s) {
				var r rune
				ok := true
				for _, h := range s[i+1 : i+5] {
					switch {
					case h >= '0' && h <= '9':
						r = r*16 + h - '0'
					case h >= 'a' && h <= 'f':
						r = r*16 + h - 'a' + 10
					case h >= 'A' && h <= 'F':
						r = r*16 + h - 'A' + 10
					default:
						ok = false
					}
				}
				if ok {
					b.WriteRune(r)
					i += 4
					continue
				}
			}
			b.WriteString(`\u`)
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
	}
	return b.String()
}
