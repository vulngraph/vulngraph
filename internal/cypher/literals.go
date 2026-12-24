package cypher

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
