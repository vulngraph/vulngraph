package yarasubset

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// ---- parsing ----

// ErrUnsupported marks a rule using a YARA feature this subset does not implement.
var ErrUnsupported = errors.New("yarasubset: unsupported construct")

type lexer struct {
	src string
	pos int
}

func (l *lexer) errf(format string, a ...any) error {
	line := 1 + strings.Count(l.src[:min(l.pos, len(l.src))], "\n")
	return fmt.Errorf("line %d: %s", line, fmt.Sprintf(format, a...))
}

func (l *lexer) unsupported(what string) error {
	line := 1 + strings.Count(l.src[:min(l.pos, len(l.src))], "\n")
	return fmt.Errorf("line %d: %s: %w", line, what, ErrUnsupported)
}

func (l *lexer) skip() {
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			l.pos++
		case strings.HasPrefix(l.src[l.pos:], "//"):
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
		case strings.HasPrefix(l.src[l.pos:], "/*"):
			end := strings.Index(l.src[l.pos+2:], "*/")
			if end < 0 {
				l.pos = len(l.src)
				return
			}
			l.pos += end + 4
		default:
			return
		}
	}
}

func (l *lexer) eof() bool { l.skip(); return l.pos >= len(l.src) }

func (l *lexer) peekWord() string {
	l.skip()
	i := l.pos
	for i < len(l.src) && (unicode.IsLetter(rune(l.src[i])) || unicode.IsDigit(rune(l.src[i])) || l.src[i] == '_') {
		i++
	}
	return l.src[l.pos:i]
}

func (l *lexer) word() string { w := l.peekWord(); l.pos += len(w); return w }

func (l *lexer) accept(tok string) bool {
	l.skip()
	if strings.HasPrefix(l.src[l.pos:], tok) {
		l.pos += len(tok)
		return true
	}
	return false
}

func (l *lexer) expect(tok string) error {
	if !l.accept(tok) {
		return l.errf("expected %q", tok)
	}
	return nil
}

// Parse loads a rule file. The whole file is rejected on the first error.
func Parse(src string) (*RuleSet, error) {
	if len(src) > MaxRuleBytes {
		return nil, fmt.Errorf("yarasubset: rule file is %d bytes, over the %d byte cap", len(src), MaxRuleBytes)
	}
	l := &lexer{src: src}
	set := &RuleSet{}
	names := map[string]bool{}
	for !l.eof() {
		r, err := l.rule()
		if err != nil {
			return nil, fmt.Errorf("Parse: %w", err)
		}
		if names[r.Name] {
			return nil, fmt.Errorf("Parse: rule %q is defined twice", r.Name)
		}
		names[r.Name] = true
		if set.rules = append(set.rules, r); len(set.rules) > MaxRules {
			return nil, fmt.Errorf("Parse: more than %d rules", MaxRules)
		}
	}
	return set, nil
}

func (l *lexer) rule() (Rule, error) {
	var r Rule
	switch w := l.word(); w {
	case "rule":
	case "private", "global":
		return r, l.unsupported(w + " rules")
	case "import", "include":
		return r, l.unsupported(w)
	default:
		return r, l.errf("expected \"rule\", found %q", w)
	}
	r.Name = l.word()
	if r.Name == "" {
		return r, l.errf("a rule needs a name")
	}
	if l.accept(":") {
		return r, l.unsupported("rule tags")
	}
	if err := l.expect("{"); err != nil {
		return r, err
	}
	for {
		switch w := l.peekWord(); w {
		case "meta":
			l.word()
			if err := l.expect(":"); err != nil {
				return r, err
			}
			if err := l.meta(&r); err != nil {
				return r, err
			}
		case "strings":
			l.word()
			if err := l.expect(":"); err != nil {
				return r, err
			}
			if err := l.strs(&r); err != nil {
				return r, err
			}
		case "condition":
			l.word()
			if err := l.expect(":"); err != nil {
				return r, err
			}
			n, err := l.orExpr(&r)
			if err != nil {
				return r, err
			}
			r.cond = n
			return r, l.expect("}")
		default:
			return r, l.errf("expected meta, strings or condition, found %q", w)
		}
	}
}

func (l *lexer) meta(r *Rule) error {
	for {
		w := l.peekWord()
		if w == "strings" || w == "condition" {
			return nil
		}
		key := l.word()
		if key == "" {
			return l.errf("expected a meta key")
		}
		if err := l.expect("="); err != nil {
			return err
		}
		l.skip()
		switch {
		case l.pos < len(l.src) && l.src[l.pos] == '"':
			s, err := l.quoted()
			if err != nil {
				return err
			}
			if key == "description" {
				r.Description = string(s)
			}
		default:
			l.word()
			l.accept("-")
		}
	}
}

func (l *lexer) quoted() ([]byte, error) {
	l.pos++ // opening quote
	var out []byte
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch c {
		case '"':
			l.pos++
			return out, nil
		case '\\':
			if l.pos+1 >= len(l.src) {
				return nil, l.errf("unterminated string")
			}
			e := l.src[l.pos+1]
			l.pos += 2
			switch e {
			case 'n':
				out = append(out, '\n')
			case 't':
				out = append(out, '\t')
			case 'r':
				out = append(out, '\r')
			case '"', '\\':
				out = append(out, e)
			case 'x':
				if l.pos+2 > len(l.src) {
					return nil, l.errf("bad \\x escape")
				}
				v, err := strconv.ParseUint(l.src[l.pos:l.pos+2], 16, 8)
				if err != nil {
					return nil, l.errf("bad \\x escape")
				}
				out = append(out, byte(v))
				l.pos += 2
			default:
				return nil, l.errf("unknown escape \\%c", e)
			}
		case '\n':
			return nil, l.errf("unterminated string")
		default:
			out = append(out, c)
			l.pos++
		}
	}
	return nil, l.errf("unterminated string")
}

func (l *lexer) strs(r *Rule) error {
	for {
		l.skip()
		if l.pos >= len(l.src) || l.src[l.pos] != '$' {
			return nil
		}
		l.pos++
		id := l.word()
		if id == "" {
			return l.errf("anonymous strings ($) are not supported")
		}
		for _, s := range r.strs {
			if s.id == id {
				return l.errf("string $%s is defined twice", id)
			}
		}
		if len(r.strs) >= maxStrings {
			return l.errf("more than %d strings in one rule", maxStrings)
		}
		if err := l.expect("="); err != nil {
			return err
		}
		def := strDef{id: id, ascii: true}
		l.skip()
		if l.pos >= len(l.src) {
			return l.errf("expected a string")
		}
		switch l.src[l.pos] {
		case '"':
			t, err := l.quoted()
			if err != nil {
				return err
			}
			if len(t) == 0 {
				return l.errf("string $%s is empty", id)
			}
			def.text = t
			if err := l.textMods(&def); err != nil {
				return err
			}
			if def.nocase {
				def.text = bytes.ToLower(def.text)
			}
		case '{':
			h, err := l.hex()
			if err != nil {
				return err
			}
			def.hex = h
			if w := l.peekWord(); w == "nocase" || w == "wide" || w == "ascii" || w == "fullword" {
				return l.errf("modifier %q does not apply to a hex string", w)
			}
		case '/':
			re, err := l.regex()
			if err != nil {
				return err
			}
			def.re = re
		default:
			return l.errf("expected a string, hex string or regular expression")
		}
		r.strs = append(r.strs, def)
	}
}

func (l *lexer) textMods(d *strDef) error {
	explicitASCII := false
	for {
		switch w := l.peekWord(); w {
		case "nocase":
			l.word()
			d.nocase = true
		case "wide":
			l.word()
			d.wide = true
		case "ascii":
			l.word()
			explicitASCII = true
		case "fullword":
			l.word()
			d.fullword = true
		case "xor", "base64", "base64wide", "private":
			return l.unsupported("string modifier " + w)
		default:
			if d.wide && !explicitASCII {
				d.ascii = false
			}
			return nil
		}
	}
}

func (l *lexer) hex() ([]int, error) {
	l.pos++ // {
	var out []int
	for {
		l.skip()
		if l.pos >= len(l.src) {
			return nil, l.errf("unterminated hex string")
		}
		c := l.src[l.pos]
		switch {
		case c == '}':
			l.pos++
			if len(out) == 0 {
				return nil, l.errf("empty hex string")
			}
			return out, nil
		case c == '[' || c == '(' || c == '|' || c == '~':
			return nil, l.unsupported("jumps, alternatives and negation in a hex string")
		case c == '?' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '?':
			out = append(out, -1)
			l.pos += 2
		case l.pos+1 < len(l.src):
			v, err := strconv.ParseUint(l.src[l.pos:l.pos+2], 16, 8)
			if err != nil {
				return nil, l.errf("bad hex byte %q (nibble wildcards are not supported)", l.src[l.pos:l.pos+2])
			}
			out = append(out, int(v))
			l.pos += 2
		default:
			return nil, l.errf("unterminated hex string")
		}
	}
}

func (l *lexer) regex() (*regexp.Regexp, error) {
	l.pos++ // opening /
	start := l.pos
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == '\n' {
			break
		}
		if c == '\\' {
			l.pos += 2
			continue
		}
		if c == '/' {
			pat := strings.ReplaceAll(l.src[start:l.pos], `\/`, `/`)
			l.pos++
			flags := ""
			for l.pos < len(l.src) && (l.src[l.pos] == 'i' || l.src[l.pos] == 's') {
				flags += string(l.src[l.pos])
				l.pos++
			}
			if flags != "" {
				pat = "(?" + flags + ")" + pat
			}
			re, err := regexp.Compile(pat)
			if err != nil {
				return nil, l.errf("regular expression: %v", err)
			}
			return re, nil
		}
		l.pos++
	}
	return nil, l.errf("unterminated regular expression")
}

func (l *lexer) orExpr(r *Rule) (node, error) {
	left, err := l.andExpr(r)
	if err != nil {
		return nil, err
	}
	for l.peekWord() == "or" {
		l.word()
		right, err := l.andExpr(r)
		if err != nil {
			return nil, err
		}
		left = orNode{left, right}
	}
	return left, nil
}

func (l *lexer) andExpr(r *Rule) (node, error) {
	left, err := l.notExpr(r)
	if err != nil {
		return nil, err
	}
	for l.peekWord() == "and" {
		l.word()
		right, err := l.notExpr(r)
		if err != nil {
			return nil, err
		}
		left = andNode{left, right}
	}
	return left, nil
}

func (l *lexer) notExpr(r *Rule) (node, error) {
	if l.peekWord() == "not" {
		l.word()
		n, err := l.notExpr(r)
		if err != nil {
			return nil, err
		}
		return notNode{n}, nil
	}
	return l.primary(r)
}

func (l *lexer) primary(r *Rule) (node, error) {
	l.skip()
	if l.accept("(") {
		n, err := l.orExpr(r)
		if err != nil {
			return nil, err
		}
		return n, l.expect(")")
	}
	if l.pos < len(l.src) && l.src[l.pos] == '$' {
		l.pos++
		id := l.word()
		for i, s := range r.strs {
			if s.id == id {
				if l.peekWord() == "at" || l.peekWord() == "in" {
					return nil, l.unsupported("string positions (at, in)")
				}
				return strNode(i), nil
			}
		}
		return nil, l.errf("condition names $%s, which the rule does not define", id)
	}
	if l.pos < len(l.src) && (l.src[l.pos] == '#' || l.src[l.pos] == '@' || l.src[l.pos] == '!') {
		return nil, l.unsupported("string counts and offsets")
	}
	w := l.peekWord()
	switch {
	case w == "true" || w == "false":
		l.word()
		return constNode(w == "true"), nil
	case w == "any" || w == "all" || isDigits(w):
		return l.ofExpr(r)
	case w == "filesize":
		l.word()
		return l.sizeExpr()
	case w == "uint8" || w == "uint16" || w == "uint32":
		return l.uintExpr(w)
	case w == "":
		return nil, l.errf("expected a condition")
	}
	return nil, l.unsupported("condition " + w)
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func (l *lexer) ofExpr(r *Rule) (node, error) {
	w := l.word()
	need := -1
	switch w {
	case "any":
		need = 1
	case "all":
	default:
		n, err := strconv.Atoi(w)
		if err != nil || n > maxConditionN {
			return nil, l.errf("bad count %q", w)
		}
		need = n
	}
	if l.word() != "of" {
		return nil, l.errf("expected \"of\"")
	}
	if l.word() != "them" {
		return nil, l.unsupported("\"of\" over anything but \"them\"")
	}
	if len(r.strs) == 0 {
		return nil, l.errf("\"of them\" in a rule with no strings")
	}
	if need > len(r.strs) {
		return nil, l.errf("%d of them, but the rule defines %d strings", need, len(r.strs))
	}
	return ofNode{need}, nil
}

func (l *lexer) number() (int64, error) {
	l.skip()
	start := l.pos
	for l.pos < len(l.src) && (unicode.IsDigit(rune(l.src[l.pos])) || unicode.IsLetter(rune(l.src[l.pos]))) {
		l.pos++
	}
	tok := l.src[start:l.pos]
	mult := int64(1)
	switch {
	case strings.HasSuffix(tok, "KB"):
		mult, tok = 1<<10, strings.TrimSuffix(tok, "KB")
	case strings.HasSuffix(tok, "MB"):
		mult, tok = 1<<20, strings.TrimSuffix(tok, "MB")
	}
	v, err := strconv.ParseInt(tok, 0, 64)
	if err != nil || v < 0 {
		return 0, l.errf("bad number %q", l.src[start:l.pos])
	}
	return v * mult, nil
}

func (l *lexer) sizeExpr() (node, error) {
	l.skip()
	for _, op := range []string{"<=", ">=", "==", "!=", "<", ">"} {
		if l.accept(op) {
			n, err := l.number()
			if err != nil {
				return nil, err
			}
			return sizeNode{op, n}, nil
		}
	}
	return nil, l.errf("expected a comparison after filesize")
}

func (l *lexer) uintExpr(w string) (node, error) {
	l.word()
	width, _ := strconv.Atoi(strings.TrimPrefix(w, "uint"))
	if err := l.expect("("); err != nil {
		return nil, err
	}
	off, err := l.number()
	if err != nil {
		return nil, err
	}
	if err := l.expect(")"); err != nil {
		return nil, err
	}
	if err := l.expect("=="); err != nil {
		return nil, l.unsupported("anything but == after " + w + "(offset)")
	}
	v, err := l.number()
	if err != nil {
		return nil, err
	}
	return uintNode{width: width, off: int(off), val: uint64(v)}, nil
}
