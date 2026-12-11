package cypher

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The lexer follows the lexer rules of the dialect's reference Cypher.g4
// grammar (ADR 101 names its source and version), with two deliberate refusals carried over
// from graphquery's guard:
//
//   - Block comments (/* */) are refused. The grammar's comment rule closes
//     /* **/ ' */ at the second */, not the first, and a guard that disagreed
//     once let a hidden DETACH DELETE run. No shipped query uses them, so the
//     dialect leaves them out rather than reproduce that rule exactly.
//   - A // comment ended by a lone \r is refused: the grammar's rule is
//     CR? (LF | EOF), so the engine lexes the comment's tail as code.
//
// Everything else — strings, escapes, backtick names, numbers, parameters —
// lexes exactly as the grammar does, so any query the guard accepted lexes the
// same here.

// lex tokenizes q. The last token is always tokEOF.
func lex(q string) ([]token, *Error) {
	if !utf8.ValidString(q) {
		i := 0
		for i < len(q) {
			r, size := utf8.DecodeRuneInString(q[i:])
			if r == utf8.RuneError && size == 1 {
				break
			}
			i += size
		}
		return nil, &Error{Pos: posAt(q, i), Code: CodeInvalidCharacter, Message: "the query is not valid UTF-8"}
	}
	l := &lexer{src: q, line: 1, col: 1}
	for {
		t, err := l.next()
		if err != nil {
			return nil, err
		}
		l.toks = append(l.toks, t)
		if t.kind == tokEOF {
			return l.toks, nil
		}
	}
}

type lexer struct {
	src  string
	off  int // next byte to read
	line int // position of off
	col  int
	toks []token
}

func (l *lexer) pos() Pos { return Pos{Offset: l.off, Line: l.line, Col: l.col} }

// advance moves past n bytes, keeping line and column current.
func (l *lexer) advance(n int) {
	end := l.off + n
	for l.off < end {
		r, size := utf8.DecodeRuneInString(l.src[l.off:])
		l.off += size
		if r == '\n' {
			l.line++
			l.col = 1
		} else {
			l.col++
		}
	}
}

func (l *lexer) peekByte(k int) byte {
	if l.off+k < len(l.src) {
		return l.src[l.off+k]
	}
	return 0
}

func (l *lexer) errAt(p Pos, code, msg, hint string) *Error {
	return &Error{Pos: p, Code: code, Message: msg, Hint: hint}
}

func (l *lexer) next() (token, *Error) {
	if err := l.skipSpace(); err != nil {
		return token{}, err
	}
	start := l.pos()
	if l.off >= len(l.src) {
		return token{kind: tokEOF, pos: start, end: l.off}, nil
	}
	c := l.src[l.off]
	switch {
	case c == '\'' || c == '"':
		return l.lexString(start)
	case c == '`':
		return l.lexQuoted(start, tokQuoted)
	case c == '$':
		return l.lexParam(start)
	case isDigit(c) || (c == '.' && isDigit(l.peekByte(1))):
		return l.lexNumber(start)
	}
	r, size := utf8.DecodeRuneInString(l.src[l.off:])
	if isIdentStart(r) {
		end := l.off + size
		for end < len(l.src) {
			r2, s2 := utf8.DecodeRuneInString(l.src[end:])
			if !isIdentPart(r2) {
				break
			}
			end += s2
		}
		text := l.src[l.off:end]
		l.advance(end - l.off)
		return token{kind: tokWord, text: text, pos: start, end: l.off}, nil
	}
	if k, n := l.punct(r, size); n > 0 {
		text := l.src[l.off : l.off+n]
		l.advance(n)
		return token{kind: k, text: text, pos: start, end: l.off}, nil
	}
	return token{}, l.errAt(start, CodeInvalidCharacter, "unexpected character "+strconv.QuoteRune(r), "")
}

// skipSpace skips whitespace and // comments.
func (l *lexer) skipSpace() *Error {
	for l.off < len(l.src) {
		c := l.src[l.off]
		if c == '/' && l.peekByte(1) == '/' {
			end := l.off + 2
			for end < len(l.src) && l.src[end] != '\n' && l.src[end] != '\r' {
				end++
			}
			if end < len(l.src) && l.src[end] == '\r' && (end+1 >= len(l.src) || l.src[end+1] != '\n') {
				return l.errAt(l.pos(), CodeUnsupportedComment, "a // comment must end with a line feed, not a lone carriage return", "end the line with \\n or \\r\\n")
			}
			l.advance(end - l.off)
			continue
		}
		if c == '/' && l.peekByte(1) == '*' {
			return l.errAt(l.pos(), CodeUnsupportedComment, "block comments (/* */) are not accepted", "use // line comments")
		}
		r, size := utf8.DecodeRuneInString(l.src[l.off:])
		if !isSpace(r) {
			return nil
		}
		l.advance(size)
	}
	return nil
}

func (l *lexer) lexString(start Pos) (token, *Error) {
	quote := l.src[l.off]
	var b strings.Builder
	i := l.off + 1
	for i < len(l.src) {
		c := l.src[i]
		switch c {
		case quote:
			l.advance(i + 1 - l.off)
			return token{kind: tokString, text: b.String(), pos: start, end: l.off}, nil
		case '\\':
			if rest := l.src[i+1:]; len(rest) > 0 && (rest[0] == 'x' || rest[0] == 'X') {
				// the dialect's grammar accepts \xHH but keeps it as written: four
				// characters, not a byte (measured: size('\x00z') is 5).
				if _, ok := hexValue(rest[1:], 2); ok {
					b.WriteString(l.src[i : i+4])
					i += 4
					continue
				}
			}
			r, n, ok := decodeEscape(l.src[i+1:])
			if !ok {
				l.advance(i - l.off)
				return token{}, l.errAt(l.pos(), CodeInvalidEscape, "invalid escape sequence in string literal",
					`valid escapes are \\ \' \" \b \f \n \r \t \xHH \uHHHH \UHHHHHHHH`)
			}
			b.WriteRune(r)
			i += 1 + n
		default:
			b.WriteByte(c)
			i++
		}
	}
	return token{}, l.errAt(start, CodeUnterminatedString, "string literal has no closing "+string(quote), "")
}

// decodeEscape decodes the escape after a backslash (the grammar's EscapedChar)
// and returns the rune and how many bytes it spans.
func decodeEscape(rest string) (rune, int, bool) {
	if rest == "" {
		return 0, 0, false
	}
	switch rest[0] {
	case '\\', '\'', '"':
		return rune(rest[0]), 1, true
	case 'b', 'B':
		return '\b', 1, true
	case 'f', 'F':
		return '\f', 1, true
	case 'n', 'N':
		return '\n', 1, true
	case 'r', 'R':
		return '\r', 1, true
	case 't', 'T':
		return '\t', 1, true
	case 'u', 'U':
		if v, ok := hexValue(rest[1:], 8); ok {
			return rune(v), 9, true
		}
		if v, ok := hexValue(rest[1:], 4); ok {
			return rune(v), 5, true
		}
	}
	return 0, 0, false
}

func hexValue(s string, n int) (uint32, bool) {
	if len(s) < n {
		return 0, false
	}
	var v uint32
	for i := 0; i < n; i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | uint32(c-'0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | uint32(c-'a'+10)
		case c >= 'A' && c <= 'F':
			v = v<<4 | uint32(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}

// lexQuoted reads a backtick-quoted name. It ends at the next backtick — a
// backslash is an ordinary character, as in the grammar — and a doubled
// backtick stands for one literal backtick.
func (l *lexer) lexQuoted(start Pos, kind tokenKind) (token, *Error) {
	var b strings.Builder
	i := l.off + 1
	for i < len(l.src) {
		if l.src[i] != '`' {
			b.WriteByte(l.src[i])
			i++
			continue
		}
		if i+1 < len(l.src) && l.src[i+1] == '`' {
			b.WriteByte('`')
			i += 2
			continue
		}
		l.advance(i + 1 - l.off)
		return token{kind: kind, text: b.String(), pos: start, end: l.off}, nil
	}
	return token{}, l.errAt(start, CodeUnterminatedIdentifier, "backtick-quoted name has no closing backtick", "")
}

func (l *lexer) lexParam(start Pos) (token, *Error) {
	l.advance(1)
	if l.off < len(l.src) {
		c := l.src[l.off]
		if c == '`' {
			t, err := l.lexQuoted(l.pos(), tokParam)
			t.pos = start
			return t, err
		}
		if isDigit(c) {
			end := l.off
			for end < len(l.src) && isDigit(l.src[end]) {
				end++
			}
			text := l.src[l.off:end]
			if len(text) > 1 && text[0] == '0' {
				return token{}, l.errAt(start, CodeInvalidNumber, "parameter number $"+text+" has a leading zero", "")
			}
			l.advance(end - l.off)
			return token{kind: tokParam, text: text, pos: start, end: l.off}, nil
		}
		r, _ := utf8.DecodeRuneInString(l.src[l.off:])
		if isIdentStart(r) {
			t, err := l.next()
			if err != nil {
				return token{}, err
			}
			return token{kind: tokParam, text: t.text, pos: start, end: t.end}, nil
		}
	}
	return token{}, l.errAt(start, CodeUnexpectedToken, "'$' must be followed by a parameter name or number", "write $name or $1")
}

// lexNumber reads an integer or float: digits, an optional fraction, and an
// optional exponent written e or E with an optional minus (the grammar has
// no e+5 form). An exponent letter not followed by digits is left for the
// next token, so 1EXPORT lexes as 1 then EXPORT, as the engine does.
func (l *lexer) lexNumber(start Pos) (token, *Error) {
	s := l.src
	i := l.off
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	intEnd := i
	isFloat := false
	if i+1 < len(s) && s[i] == '.' && isDigit(s[i+1]) {
		isFloat = true
		i++
		for i < len(s) && isDigit(s[i]) {
			i++
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		j := i + 1
		if j < len(s) && s[j] == '-' {
			j++
		}
		if j < len(s) && isDigit(s[j]) {
			isFloat = true
			for j < len(s) && isDigit(s[j]) {
				j++
			}
			i = j
		}
	}
	text := s[l.off:i]
	if !isFloat {
		if intEnd-l.off > 1 && s[l.off] == '0' {
			return token{}, l.errAt(start, CodeInvalidNumber, "integer "+text+" has a leading zero", "")
		}
		l.advance(i - l.off)
		return token{kind: tokInt, text: text, pos: start, end: l.off}, nil
	}
	if _, err := strconv.ParseFloat(text, 64); err != nil {
		return token{}, l.errAt(start, CodeInvalidNumber, "number "+text+" is out of range", "")
	}
	l.advance(i - l.off)
	return token{kind: tokFloat, text: text, pos: start, end: l.off}, nil
}

// punct matches the longest operator at the current offset, including the
// grammar's Unicode dash and arrowhead alternatives.
func (l *lexer) punct(r rune, size int) (tokenKind, int) {
	two := ""
	if l.off+2 <= len(l.src) {
		two = l.src[l.off : l.off+2]
	}
	switch two {
	case "..":
		return tokDotDot, 2
	case "<>":
		return tokNeq, 2
	case "<=":
		return tokLe, 2
	case ">=":
		return tokGe, 2
	case "=~":
		return tokRegex, 2
	case "<<":
		return tokShiftL, 2
	case ">>":
		return tokShiftR, 2
	case "!=":
		return tokBangEq, 2
	}
	switch r {
	case '(':
		return tokLParen, 1
	case ')':
		return tokRParen, 1
	case '[':
		return tokLBracket, 1
	case ']':
		return tokRBracket, 1
	case '{':
		return tokLBrace, 1
	case '}':
		return tokRBrace, 1
	case ',':
		return tokComma, 1
	case '.':
		return tokDot, 1
	case ':':
		return tokColon, 1
	case ';':
		return tokSemicolon, 1
	case '|':
		return tokPipe, 1
	case '&':
		return tokAmp, 1
	case '+':
		return tokPlus, 1
	case '*':
		return tokStar, 1
	case '/':
		return tokSlash, 1
	case '%':
		return tokPercent, 1
	case '^':
		return tokCaret, 1
	case '=':
		return tokEq, 1
	case '!':
		return tokBang, 1
	case '-', '­', '‐', '‑', '‒', '–', '—', '―', '−',
		'﹘', '﹣', '－':
		return tokMinus, size
	case '<', '⟨', '〈', '﹤', '＜':
		return tokLt, size
	case '>', '⟩', '〉', '﹥', '＞':
		return tokGt, size
	}
	return 0, 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// isIdentStart and isIdentPart approximate the grammar's ID_Start / Pc and
// ID_Continue / Sc classes with Go's Unicode tables.
func isIdentStart(r rune) bool {
	return unicode.IsLetter(r) || unicode.Is(unicode.Nl, r) || unicode.Is(unicode.Pc, r)
}

func isIdentPart(r rune) bool {
	return isIdentStart(r) || unicode.IsDigit(r) || unicode.Is(unicode.Mn, r) ||
		unicode.Is(unicode.Mc, r) || unicode.Is(unicode.Sc, r)
}

func isSpace(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x1f,
		' ', '᠎', ' ', ' ', ' ', ' ', ' ', ' ', ' ',
		' ', ' ', ' ', ' ', ' ', ' ', ' ', '　', ' ',
		' ':
		return true
	}
	return false
}

// posAt computes the position of byte offset off in q.
func posAt(q string, off int) Pos {
	p := Pos{Offset: off, Line: 1, Col: 1}
	for _, r := range q[:off] {
		if r == '\n' {
			p.Line++
			p.Col = 1
		} else {
			p.Col++
		}
	}
	return p
}
