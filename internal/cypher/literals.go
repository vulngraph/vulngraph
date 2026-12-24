package cypher

import (
	"fmt"
	"strings"
)

// Literal is one string literal in a query: its byte span in the text, quotes
// included, and its decoded value.
type Literal struct {
	Start, End int
	Value      string
}

// StringLiterals returns every string literal in q, in text order, as the
// lexer reads them: a quote inside a comment or a backtick name is not one.
// The error is Parse's lexing error, an *Error.
func StringLiterals(q string) ([]Literal, error) {
	toks, err := lex(q)
	if err != nil {
		return nil, err
	}
	var out []Literal
	for _, t := range toks {
		if t.kind == tokString {
			out = append(out, Literal{Start: t.pos.Offset, End: t.end, Value: t.text})
		}
	}
	return out, nil
}

// Parameters returns the distinct parameter names q references ($id gives
// "id"), in text order, as the lexer reads them: a $ inside a string, a
// comment or a backtick name is not one. The error is Parse's lexing error,
// an *Error.
func Parameters(q string) ([]string, error) {
	toks, err := lex(q)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, t := range toks {
		if t.kind == tokParam && !seen[t.text] {
			seen[t.text] = true
			out = append(out, t.text)
		}
	}
	return out, nil
}

// UnboundParameters is the refusal for a query run without parameter values
// that references some ($id, $src_id): it names each and says how to write
// the value instead. "" when q references none, or does not lex (the parser
// reports that error itself). Caller-supplied Cypher never carries values, so
// every reference it makes is unbound.
func UnboundParameters(q string) string {
	names, err := Parameters(q)
	if err != nil || len(names) == 0 {
		return ""
	}
	refs := make([]string, len(names))
	for i, n := range names {
		refs[i] = "$" + n
	}
	verb := "it is"
	if len(refs) > 1 {
		verb = "they are"
	}
	return fmt.Sprintf("the query references %s, but a caller-supplied query takes no parameter values, so %s missing; "+
		"write each value into the query as a literal (for example {id: 'the-id'} in place of {id: $id})",
		strings.Join(refs, ", "), verb)
}
