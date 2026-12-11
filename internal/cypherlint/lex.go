package cypherlint

// tokKind classifies a lexed token. The lexer is deliberately small: it only
// has to find identifiers, punctuation and literals well enough to walk node
// and relationship patterns. It is not the read-only guard (graphquery is), so
// on input it cannot lex it stops early and the linter stays silent.
type tokKind int

const (
	tokIdent  tokKind = iota // bare identifier or keyword
	tokQuoted                // backtick-quoted identifier
	tokString                // 'single' or "double" quoted string
	tokNumber
	tokPunct // a single punctuation byte
)

type token struct {
	kind tokKind
	text string // identifier name (without backticks), punct byte, or raw literal
	pos  int    // byte offset in the query
}

func (t token) is(p string) bool { return t.kind == tokPunct && t.text == p }

func isIdentStart(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// lex splits q into tokens, dropping whitespace and comments. ok is false when a
// literal or block comment is unterminated; the tokens before it are returned.
func lex(q string) (toks []token, ok bool) {
	for i := 0; i < len(q); {
		c := q[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '/' && i+1 < len(q) && q[i+1] == '/':
			for i < len(q) && q[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(q) && q[i+1] == '*':
			end := indexFrom(q, "*/", i+2)
			if end < 0 {
				return toks, false
			}
			i = end + 2
		case c == '`':
			end := indexFrom(q, "`", i+1)
			if end < 0 {
				return toks, false
			}
			toks = append(toks, token{tokQuoted, q[i+1 : end], i})
			i = end + 1
		case c == '\'' || c == '"':
			end := stringEnd(q, i)
			if end < 0 {
				return toks, false
			}
			toks = append(toks, token{tokString, q[i : end+1], i})
			i = end + 1
		case isIdentStart(c):
			j := i + 1
			for j < len(q) && (isIdentStart(q[j]) || isDigit(q[j])) {
				j++
			}
			toks = append(toks, token{tokIdent, q[i:j], i})
			i = j
		case isDigit(c):
			j := i + 1
			for j < len(q) && isDigit(q[j]) {
				j++
			}
			toks = append(toks, token{tokNumber, q[i:j], i})
			i = j
		default:
			toks = append(toks, token{tokPunct, q[i : i+1], i})
			i++
		}
	}
	return toks, true
}

func indexFrom(s, sub string, from int) int {
	for i := from; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// stringEnd returns the index of the quote closing the string opened at
// q[start], honouring backslash escapes, or -1 when it is unterminated.
func stringEnd(q string, start int) int {
	quote := q[start]
	for i := start + 1; i < len(q); i++ {
		switch q[i] {
		case '\\':
			i++
		case quote:
			return i
		}
	}
	return -1
}

// lineCol converts a byte offset to a 1-based line and column.
func lineCol(q string, pos int) (line, col int) {
	line, col = 1, 1
	for i := 0; i < pos && i < len(q); i++ {
		if q[i] == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}
