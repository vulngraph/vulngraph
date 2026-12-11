package cypher

import "fmt"

// Error codes. They are stable: agents and the validate_cypher API match on
// them, so a code is never renamed or reused for a different failure.
const (
	// CodeSyntax is a grammar violation that is not a single wrong token, such
	// as a chained comparison or RETURN before the end of the query.
	CodeSyntax = "syntax_error"
	// CodeUnexpectedToken is a token where the grammar needs something else.
	CodeUnexpectedToken = "unexpected_token"
	// CodeUnexpectedEnd is input that stops before the query is complete.
	CodeUnexpectedEnd = "unexpected_end"
	// CodeNotReadOnly is a write, DDL, IO, procedure or transaction keyword,
	// or a second statement. Only read queries are accepted.
	CodeNotReadOnly = "not_read_only"
	// CodeReservedWord is a reserved word used as a name without backticks.
	CodeReservedWord = "reserved_word"
	// CodeUnterminatedString is a string literal with no closing quote.
	CodeUnterminatedString = "unterminated_string"
	// CodeUnterminatedIdentifier is a backtick-quoted name with no closing backtick.
	CodeUnterminatedIdentifier = "unterminated_identifier"
	// CodeInvalidEscape is a backslash escape the dialect does not define.
	CodeInvalidEscape = "invalid_escape"
	// CodeInvalidNumber is a malformed or out-of-range number literal.
	CodeInvalidNumber = "invalid_number"
	// CodeInvalidCharacter is a character no token starts with, or input that
	// is not valid UTF-8.
	CodeInvalidCharacter = "invalid_character"
	// CodeUnsupportedComment is a block comment, or a line comment ended by a
	// lone carriage return. See lexer.go for why both are refused.
	CodeUnsupportedComment = "unsupported_comment"
	// CodeUnsupported is a construct the dialect deliberately leaves out.
	CodeUnsupported = "unsupported"
	// CodeTooComplex is a query nested deeper than the parser allows.
	CodeTooComplex = "too_complex"
)

// Pos is a position in the query text. Offset is a byte offset; Line and Col
// are 1-based, and Col counts runes.
type Pos struct {
	Offset int
	Line   int
	Col    int
}

// Error is every error Parse returns. Message says what was wrong and what was
// expected; Hint, when set, says how to fix it.
type Error struct {
	Pos     Pos
	Code    string
	Message string
	Hint    string
}

func (e *Error) Error() string {
	s := fmt.Sprintf("line %d, column %d: %s", e.Pos.Line, e.Pos.Col, e.Message)
	if e.Hint != "" {
		s += " (" + e.Hint + ")"
	}
	return s
}

const readOnlyHint = "only read queries are accepted: MATCH, OPTIONAL MATCH, UNWIND, WITH and RETURN"
