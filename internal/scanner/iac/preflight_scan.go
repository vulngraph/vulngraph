package iac

import "strings"

// Operator classes, lowest precedence first. A chain of one class parses as
// nested expressions, one per operator; an operator of a lower class ends the
// operands of every higher one.
const (
	opTernary = iota
	opOr
	opAnd
	opCompare
	opAdd
	opMultiply
	opUnary
	opSplat
	opClasses
)

// scanFrame is one level of nestingDepth's lexical stack.
type scanFrame struct {
	kind byte   // 0 the file, '(' '[' '{' a bracket, '"' a string, 'h' a heredoc, '$' an interpolation
	term string // a heredoc's terminator
	// run is each class's current chain in the expression, longest its
	// longest chain within one operand of the classes below.
	run, longest      [opClasses]int
	nest, deepestNest int // open template directives in a string or heredoc
	inner             int // the deepest frame closed in the current expression
	settled           int // the deepest expression of this frame already ended
}

// depth is how deep the parser recurses below this frame: along any path,
// at most each class's longest chain, the open directives, and the deepest
// frame closed inside.
func (f *scanFrame) depth() int {
	d := f.inner + f.deepestNest
	for _, n := range f.longest {
		d += n
	}
	return max(f.settled, d)
}

func (f *scanFrame) operator(class int) {
	f.run[class]++
	f.longest[class] = max(f.longest[class], f.run[class])
	for higher := class + 1; higher < opClasses; higher++ {
		f.run[higher] = 0
	}
}

func (f *scanFrame) endExpression() {
	f.settled = f.depth()
	f.run, f.longest, f.inner = [opClasses]int{}, [opClasses]int{}, 0
}

// nestingDepth estimates how deeply the HCL parser will recurse into
// content, without parsing it. It follows the lexical structure the parser
// does: comments, quoted strings and heredocs are skipped, and an
// interpolation inside one (${ or %{) is code again. It counts what the
// parser recurses into: every open bracket, brace and interpolation, every
// open template directive, and the operator chains of an expression, each
// precedence class on its own. An expression ends at a comma, or at a
// newline outside brackets. It errs high: the classes' chains add up, as if
// one path ran through the longest of each.
func nestingDepth(content string) int {
	stack := []scanFrame{{}}
	push := func(f scanFrame) { stack = append(stack, f) }
	pop := func() {
		if len(stack) > 1 {
			child := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			parent := &stack[len(stack)-1]
			parent.inner = max(parent.inner, 1+child.depth())
		}
	}
	unwind := func() int {
		for len(stack) > 1 {
			pop()
		}
		return stack[0].depth()
	}
	lineStart, operand := true, false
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
				operand = true
			case interpolationAt(content, i):
				directive(f, content, i)
				push(scanFrame{kind: '$'})
				operand = false
				i++
			}
			continue
		case 'h':
			if lineStart && heredocEndsAt(content, i, f.term) {
				pop()
				operand = true
				for i+1 < len(content) && content[i+1] != '\n' {
					i++
				}
				continue
			}
			lineStart = c == '\n'
			if interpolationAt(content, i) {
				directive(f, content, i)
				push(scanFrame{kind: '$'})
				operand = false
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
				return unwind()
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
			f.operator(opCompare)
			operand = false
			i++
		case c == '[' && strings.HasPrefix(content[i:], "[*]"), c == '.' && strings.HasPrefix(content[i:], ".*"):
			// A splat: the parser recurses once per splat in a chain.
			f.operator(opSplat)
			if c == '[' {
				i += 2 // past "*]"
			} else {
				i++ // past "*"
			}
		case c == '(' || c == '[' || c == '{':
			push(scanFrame{kind: c})
			operand = false
		case c == ')' || c == ']' || c == '}':
			pop()
			operand = true
		case c == ',':
			f.endExpression()
			operand = false
		case c == '\n':
			if f.kind == 0 || f.kind == '{' {
				f.endExpression()
				operand = false
			}
		case identStart(c):
			// A hyphen inside a name is part of it, not a minus.
			for i+1 < len(content) && identByte(content[i+1]) {
				i++
			}
			operand = true
		case '0' <= c && c <= '9':
			for i+1 < len(content) && '0' <= content[i+1] && content[i+1] <= '9' {
				i++
			}
			operand = true
		default:
			if class, width := operatorAt(content, i, operand); width > 0 {
				if class >= 0 {
					f.operator(class)
				}
				operand = false
				i += width - 1
			}
		}
	}
	return unwind()
}

// operatorAt reads the operator at i: its class (-1 for one the parser does
// not nest on: =, => and the : of a conditional or object) and its width,
// 0 when none starts there. A minus after an operand subtracts; any other
// minus negates.
func operatorAt(s string, i int, operand bool) (class, width int) {
	if i+1 < len(s) {
		switch s[i : i+2] {
		case "==", "!=", "<=", ">=":
			return opCompare, 2
		case "&&":
			return opAnd, 2
		case "||":
			return opOr, 2
		case "=>":
			return -1, 2
		}
	}
	switch s[i] {
	case '?':
		return opTernary, 1
	case ':', '=':
		return -1, 1
	case '+':
		return opAdd, 1
	case '-':
		if operand {
			return opAdd, 1
		}
		return opUnary, 1
	case '!':
		return opUnary, 1
	case '*', '/', '%':
		return opMultiply, 1
	case '<', '>':
		return opCompare, 1
	}
	return -1, 0
}

// identStart and identByte are the bytes of an HCL identifier: letters
// (any non-ASCII byte is taken for one), digits, underscores and hyphens.
func identStart(c byte) bool {
	return c == '_' || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || c >= 0x80
}

func identByte(c byte) bool { return identStart(c) || c == '-' || ('0' <= c && c <= '9') }

// directive counts a template directive opening at i in a string or heredoc
// frame: %{if} and %{for} nest until their %{endif} and %{endfor}, and the
// parser recurses once per level.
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
		f.nest++
		f.deepestNest = max(f.deepestNest, f.nest)
	case "endif", "endfor":
		f.nest = max(f.nest-1, 0)
	}
}

// interpolationAt reports whether a template sequence (${ or %{) starts at i,
// not escaped as $${ or %%{.
func interpolationAt(s string, i int) bool {
	if i+1 >= len(s) || s[i+1] != '{' || (s[i] != '$' && s[i] != '%') {
		return false
	}
	return i == 0 || s[i-1] != s[i]
}

// heredocStartAt reads a heredoc opener (<<ID or <<-ID, ID an identifier) at
// i: its terminator, and how many bytes to skip to the end of its first line.
func heredocStartAt(s string, i int) (term string, skip int, ok bool) {
	j := i + 2
	if j < len(s) && s[j] == '-' {
		j++
	}
	if j >= len(s) || !identStart(s[j]) {
		return "", 0, false
	}
	k := j + 1
	for k < len(s) && identByte(s[k]) {
		k++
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
