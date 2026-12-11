package iac

import "strings"

// scanFrame is one level of nestingDepth's lexical stack.
type scanFrame struct {
	kind byte   // 0 the file, '(' '[' '{' a bracket, '"' a string, 'h' a heredoc, '$' an interpolation
	ops  int    // operators so far in the current expression of a code frame
	term string // a heredoc's terminator
}

// nestingDepth estimates how deeply the HCL parser will recurse into
// content, without parsing it. It follows the lexical structure the parser
// does: comments, quoted strings and heredocs are skipped, and an
// interpolation inside one (${ or %{) is code again. It counts what the
// parser recurses into: every open bracket, brace and interpolation, and
// every operator (unary, binary, the ? and : of a conditional) in one
// expression, since a chain of them parses as nested calls. An expression
// ends at a comma, or at a newline outside brackets. It errs high: an
// operator written as two characters counts once, and nothing else is
// discounted.
func nestingDepth(content string) int {
	stack := []scanFrame{{}}
	deepest := 0
	push := func(f scanFrame) {
		stack = append(stack, f)
		deepest = max(deepest, len(stack)-1+stack[len(stack)-2].ops)
	}
	pop := func() {
		if len(stack) > 1 {
			stack = stack[:len(stack)-1]
		}
	}
	lineStart := true
	for i := 0; i < len(content); i++ {
		c := content[i]
		f := &stack[len(stack)-1]
		switch f.kind {
		case '"':
			switch {
			case c == '\\':
				i++
			case c == '"':
				pop()
			case interpolationAt(content, i):
				directive(f, content, i)
				push(scanFrame{kind: '$'})
				i++
			}
			continue
		case 'h':
			if lineStart && heredocEndsAt(content, i, f.term) {
				pop()
				for i+1 < len(content) && content[i+1] != '\n' {
					i++
				}
				continue
			}
			lineStart = c == '\n'
			if interpolationAt(content, i) {
				directive(f, content, i)
				push(scanFrame{kind: '$'})
				i++
			}
			continue
		}
		switch {
		case c == '#' || (c == '/' && i+1 < len(content) && content[i+1] == '/'):
			for i+1 < len(content) && content[i+1] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(content) && content[i+1] == '*':
			end := strings.Index(content[i+2:], "*"+"/")
			if end < 0 {
				return deepest
			}
			i += end + 3
		case c == '"':
			push(scanFrame{kind: '"'})
		case c == '<' && strings.HasPrefix(content[i:], "<<"):
			if term, skip, ok := heredocStartAt(content, i); ok {
				push(scanFrame{kind: 'h', term: term})
				i += skip
				lineStart = true
				continue
			}
			f.ops++
			i++
		case c == '[' && strings.HasPrefix(content[i:], "[*]"), c == '.' && strings.HasPrefix(content[i:], ".*"):
			// A splat: the parser recurses once per splat in a chain.
			f.ops++
			if c == '[' {
				i += 2 // past "*]"
			} else {
				i++ // past "*"
			}
		case c == '(' || c == '[' || c == '{':
			push(scanFrame{kind: c})
		case c == ')' || c == ']' || c == '}':
			pop()
		case c == ',':
			f.ops = 0
		case c == '\n':
			if f.kind == 0 || f.kind == '{' {
				f.ops = 0
			}
		case isOperatorByte(c):
			if !secondOperatorByte(content, i) {
				f.ops++
			}
		}
		deepest = max(deepest, len(stack)-1+stack[len(stack)-1].ops)
	}
	return deepest
}

// directive counts a template directive opening at i in a string or heredoc
// frame: %{if} and %{for} nest until their %{endif} and %{endfor}, and the
// parser recurses once per level, so they count like operators of the
// template.
func directive(f *scanFrame, content string, i int) {
	if content[i] != '%' {
		return
	}
	word := strings.TrimLeft(content[i+2:], "~ \t")
	end := strings.IndexFunc(word, func(r rune) bool { return r < 'a' || r > 'z' })
	if end >= 0 {
		word = word[:end]
	}
	switch word {
	case "if", "for":
		f.ops++
	case "endif", "endfor":
		f.ops = max(f.ops-1, 0)
	}
}

func isOperatorByte(c byte) bool { return strings.IndexByte("?:+-*/%<>=!&|", c) >= 0 }

// secondOperatorByte reports whether content[i] completes a two-character
// operator (==, !=, <=, >=, &&, ||), which counts once.
func secondOperatorByte(content string, i int) bool {
	return i > 0 && strings.IndexByte("=&|", content[i]) >= 0 && strings.IndexByte("=!<>&|", content[i-1]) >= 0
}

// interpolationAt reports whether a template sequence (${ or %{) starts at i,
// not escaped as $${ or %%{.
func interpolationAt(s string, i int) bool {
	if i+1 >= len(s) || s[i+1] != '{' || (s[i] != '$' && s[i] != '%') {
		return false
	}
	return i == 0 || s[i-1] != s[i]
}

// heredocStartAt reads a heredoc opener (<<ID or <<-ID) at i: its terminator,
// and how many bytes to skip to the end of its first line.
func heredocStartAt(s string, i int) (term string, skip int, ok bool) {
	j := i + 2
	if j < len(s) && s[j] == '-' {
		j++
	}
	k := j
	for k < len(s) && (s[k] == '_' || ('a' <= s[k] && s[k] <= 'z') || ('A' <= s[k] && s[k] <= 'Z') || (k > j && '0' <= s[k] && s[k] <= '9')) {
		k++
	}
	if k == j {
		return "", 0, false
	}
	nl := strings.IndexByte(s[k:], '\n')
	if nl < 0 {
		return "", 0, false
	}
	return s[j:k], k + nl - i, true
}

// heredocEndsAt reports whether the line starting at i is a heredoc's
// terminator line.
func heredocEndsAt(s string, i int, term string) bool {
	end := strings.IndexByte(s[i:], '\n')
	if end < 0 {
		end = len(s) - i
	}
	return strings.TrimSpace(s[i:i+end]) == term
}
