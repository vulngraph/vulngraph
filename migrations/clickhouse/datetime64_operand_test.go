package clickhouse

import (
	"regexp"
	"strconv"
	"strings"
)

// The operand reader behind TestDateTime64StrictBoundsAreDateTime64. It fails
// closed: only a bare identifier, a column reference or a scalar subquery is
// "not a constant" (part pruning cannot use it); every other operand is a
// constant, and a constant is safe only as one of the DateTime64 forms below
// with a known precision. An unrecognised function, CASE, a literal or a bound
// parameter is a constant of unknown type, which the guard flags.

// operandPrecision reports whether expr's leading term is a constant and, if
// so, the DateTime64 precision it carries (-1 for any other type). aliases maps
// a name defined in the same SQL text (`<expr> AS name`) to its expression.
func operandPrecision(expr string, aliases map[string]string) (precision int, constant bool) {
	return operandAt(expr, aliases, 0)
}

func operandAt(expr string, aliases map[string]string, depth int) (int, bool) {
	e := strings.TrimSpace(expr)
	if e == "" {
		return -1, true // spliced in from outside this literal: unknown
	}
	switch c := e[0]; {
	case c == '(':
		inner := topLevelArgs(e)
		if len(inner) == 0 {
			return -1, true
		}
		if first := strings.TrimSpace(inner[0]); len(first) >= 6 && strings.EqualFold(first[:6], "SELECT") {
			return 0, false
		}
		return operandAt(inner[0], aliases, depth)
	case isIdentStart(c) || c == '`' || c == '"':
		name, rest, dotted := readIdent(e)
		if strings.HasPrefix(strings.TrimSpace(rest), "(") && !dotted {
			return callPrecision(name, strings.TrimSpace(rest))
		}
		switch strings.ToUpper(name) {
		case "CASE", "NULL", "INTERVAL", "TRUE", "FALSE", "DATE", "TIMESTAMP", "NOT":
			return -1, true
		}
		if a, ok := aliases[name]; ok && !dotted && depth < 4 {
			return operandAt(a, aliases, depth+1)
		}
		return 0, false
	}
	return -1, true // a literal, a bound parameter, a sign or anything unrecognised
}

var castDateTime64 = regexp.MustCompile(`(?is)\bAS\s+(?:Nullable\(\s*)?DateTime64\(\s*(\d)`)

// callPrecision is the DateTime64 precision of a call to name with the
// parenthesised args, or -1 for any function not known to return DateTime64.
func callPrecision(name, args string) (int, bool) {
	list := topLevelArgs(args)
	at := func(i int) int {
		if len(list) <= i {
			return -1
		}
		p, err := strconv.Atoi(strings.TrimSpace(list[i]))
		if err != nil {
			return -1
		}
		return p
	}
	switch strings.ToLower(name) {
	case "fromunixtimestamp64nano":
		return 9, true
	case "fromunixtimestamp64micro":
		return 6, true
	case "fromunixtimestamp64milli":
		return 3, true
	case "now64":
		if len(list) == 0 || strings.TrimSpace(list[0]) == "" {
			return 3, true
		}
		return at(0), true
	case "todatetime64", "parsedatetime64besteffort", "parsedatetime64besteffortornull", "parsedatetime64besteffortorzero":
		return at(1), true
	case "cast":
		if m := castDateTime64.FindStringSubmatch(args); m != nil {
			p, _ := strconv.Atoi(m[1])
			return p, true
		}
	}
	return -1, true
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isWordByte(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') }

// readIdent reads a possibly quoted, possibly dotted identifier from the start
// of s and returns its last part unquoted, the text after it, and whether it
// was qualified.
func readIdent(s string) (name, rest string, dotted bool) {
	i := 0
	for {
		var part string
		if i < len(s) && (s[i] == '`' || s[i] == '"') {
			end := strings.IndexByte(s[i+1:], s[i])
			if end < 0 {
				return s[i+1:], "", dotted
			}
			part, i = s[i+1:i+1+end], i+end+2
		} else {
			j := i
			for j < len(s) && isWordByte(s[j]) {
				j++
			}
			part, i = s[i:j], j
		}
		if i < len(s) && s[i] == '.' {
			dotted = true
			i++
			continue
		}
		return part, s[i:], dotted
	}
}

// topLevelArgs splits the parenthesised list s starts with into its top-level,
// comma-separated arguments.
func topLevelArgs(s string) []string {
	if !strings.HasPrefix(s, "(") {
		return nil
	}
	var args []string
	depth, start, quoted := 0, 1, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\'':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return append(args, s[start:i])
			}
		case c == ',' && depth == 1:
			args = append(args, s[start:i])
			start = i + 1
		}
	}
	return args
}

// operandKeywords end an operand read backwards.
var operandKeywords = map[string]bool{
	"AND": true, "OR": true, "NOT": true, "WHERE": true, "PREWHERE": true, "HAVING": true, "ON": true,
	"WHEN": true, "THEN": true, "ELSE": true, "SELECT": true, "WITH": true, "BY": true, "AS": true, "IF": true,
}

// operandBefore returns the expression that ends at s[end], read backwards to
// the nearest top-level comma, open parenthesis, comparison or keyword.
func operandBefore(s string, end int) string {
	depth := 0
	var quote byte
	i := end
	for i > 0 {
		c := s[i-1]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '`' || c == '"':
			quote = c
		case c == ')':
			depth++
		case c == '(':
			if depth == 0 {
				return strings.TrimSpace(s[i:end])
			}
			depth--
		case depth == 0 && (c == ',' || c == '<' || c == '>' || c == '=' || c == '!'):
			return strings.TrimSpace(s[i:end])
		case depth == 0 && isWordByte(c):
			j := i - 1
			for j > 0 && isWordByte(s[j-1]) {
				j--
			}
			if operandKeywords[strings.ToUpper(s[j:i])] && (j == 0 || !strings.ContainsRune(".`\"", rune(s[j-1]))) {
				return strings.TrimSpace(s[i:end])
			}
			i = j
			continue
		}
		i--
	}
	return strings.TrimSpace(s[:end])
}

var aliasDef = regexp.MustCompile("(?i)\\bAS\\s+([`\"]?)([A-Za-z_]\\w*)([`\"]?)")

// sqlAliases maps every `<expr> AS name` in sql to its expression. A CTE
// (`name AS (SELECT …)`) names a table, not a value, and is not matched.
func sqlAliases(sql string) map[string]string {
	out := map[string]string{}
	for _, m := range aliasDef.FindAllStringSubmatchIndex(sql, -1) {
		if sql[m[2]:m[3]] != sql[m[6]:m[7]] {
			continue
		}
		if expr := operandBefore(sql, m[0]); expr != "" {
			out[sql[m[4]:m[5]]] = expr
		}
	}
	return out
}
