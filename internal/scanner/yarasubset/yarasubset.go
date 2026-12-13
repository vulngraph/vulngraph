// Package yarasubset matches files against rules written in a documented
// subset of the YARA language, in pure Go (no cgo, no libyara).
//
// It is a subset on purpose, and a strict one: a rule that uses anything this
// package does not implement (modules, jumps in hex strings, counts, private
// rules, includes) fails to load with an error naming the construct. A rule is
// never half-applied, so a loaded rule means what a YARA engine would mean by it.
//
// Supported: text strings with nocase, ascii, wide and fullword; hex strings
// with ?? wildcards; regular expressions (RE2, so linear time) with i and s
// flags; conditions built from $id, "any|all|N of them", filesize comparisons
// (KB, MB), uint8/16/32(offset) == value, true, false, and, or, not and
// parentheses. Every match reads at most the bytes it is given, and every file
// is matched in time linear in its size and the number of strings.
package yarasubset

import (
	"bytes"
	"regexp"
)

// Load bounds, so a hostile or mistaken rule file cannot hold the scanner.
const (
	MaxRuleBytes  = 8 << 20
	MaxRules      = 5000
	maxStrings    = 256
	maxConditionN = 64
)

// Rule is one loaded rule.
type Rule struct {
	Name        string
	Description string
	strs        []strDef
	cond        node
}

// Match is one rule that matched a file.
type Match struct {
	Rule        string
	Description string
}

// RuleSet is a loaded rule file. It is safe for concurrent use.
type RuleSet struct{ rules []Rule }

// Len is the number of rules.
func (s *RuleSet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.rules)
}

// Match returns every rule that matches body.
func (s *RuleSet) Match(body []byte) []Match {
	if s == nil {
		return nil
	}
	var out []Match
	for i := range s.rules {
		r := &s.rules[i]
		if r.matches(body) {
			out = append(out, Match{Rule: r.Name, Description: r.Description})
		}
	}
	return out
}

type matchState struct {
	body  []byte
	lower []byte
	found []int8 // 0 unknown, 1 yes, -1 no
}

func (r *Rule) matches(body []byte) bool {
	st := &matchState{body: body, found: make([]int8, len(r.strs))}
	return r.cond.eval(r, st)
}

func (st *matchState) lowered() []byte {
	if st.lower == nil {
		st.lower = bytes.ToLower(st.body)
	}
	return st.lower
}

func (r *Rule) has(st *matchState, i int) bool {
	if st.found[i] == 0 {
		st.found[i] = -1
		if r.strs[i].find(st) {
			st.found[i] = 1
		}
	}
	return st.found[i] == 1
}

// ---- strings ----

type strDef struct {
	id       string
	text     []byte // ascii text, already lowercased when nocase
	nocase   bool
	wide     bool
	ascii    bool
	fullword bool
	hex      []int // byte value, or -1 for a wildcard
	re       *regexp.Regexp
}

func (s *strDef) find(st *matchState) bool {
	switch {
	case s.re != nil:
		return s.re.Match(st.body)
	case s.hex != nil:
		return findHex(st.body, s.hex)
	}
	hay := st.body
	if s.nocase {
		hay = st.lowered()
	}
	if s.ascii && s.index(hay, s.text) {
		return true
	}
	return s.wide && s.index(hay, widen(s.text))
}

func (s *strDef) index(hay, needle []byte) bool {
	for off := 0; off <= len(hay)-len(needle); {
		i := bytes.Index(hay[off:], needle)
		if i < 0 {
			return false
		}
		at := off + i
		if !s.fullword || boundaryOK(hay, at, len(needle)) {
			return true
		}
		off = at + 1
	}
	return false
}

func boundaryOK(b []byte, at, n int) bool {
	word := func(c byte) bool {
		return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	return (at == 0 || !word(b[at-1])) && (at+n >= len(b) || !word(b[at+n]))
}

func widen(b []byte) []byte {
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, c, 0)
	}
	return out
}

func findHex(body []byte, pat []int) bool {
	if len(pat) == 0 || len(body) < len(pat) {
		return false
	}
	anchor := -1
	for i, p := range pat {
		if p >= 0 {
			anchor = i
			break
		}
	}
	for start := 0; start <= len(body)-len(pat); start++ {
		if anchor >= 0 {
			j := bytes.IndexByte(body[start+anchor:], byte(pat[anchor]))
			if j < 0 {
				return false
			}
			start += j
			if start > len(body)-len(pat) {
				return false
			}
		}
		ok := true
		for i, p := range pat {
			if p >= 0 && body[start+i] != byte(p) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// ---- conditions ----

type node interface{ eval(*Rule, *matchState) bool }

type (
	andNode   struct{ l, r node }
	orNode    struct{ l, r node }
	notNode   struct{ n node }
	constNode bool
	strNode   int
	ofNode    struct{ need int } // need < 0: all
	sizeNode  struct {
		op string
		n  int64
	}
	uintNode struct {
		width int
		off   int
		val   uint64
	}
)

func (n andNode) eval(r *Rule, s *matchState) bool { return n.l.eval(r, s) && n.r.eval(r, s) }
func (n orNode) eval(r *Rule, s *matchState) bool  { return n.l.eval(r, s) || n.r.eval(r, s) }
func (n notNode) eval(r *Rule, s *matchState) bool { return !n.n.eval(r, s) }
func (n constNode) eval(*Rule, *matchState) bool   { return bool(n) }
func (n strNode) eval(r *Rule, s *matchState) bool { return r.has(s, int(n)) }

func (n ofNode) eval(r *Rule, s *matchState) bool {
	need, hit := n.need, 0
	if need < 0 {
		need = len(r.strs)
	}
	for i := range r.strs {
		if r.has(s, i) {
			if hit++; hit >= need {
				return true
			}
		}
	}
	return need == 0
}

func (n sizeNode) eval(_ *Rule, s *matchState) bool {
	sz := int64(len(s.body))
	switch n.op {
	case "<":
		return sz < n.n
	case "<=":
		return sz <= n.n
	case ">":
		return sz > n.n
	case ">=":
		return sz >= n.n
	case "==":
		return sz == n.n
	}
	return sz != n.n
}

func (n uintNode) eval(_ *Rule, s *matchState) bool {
	if n.off < 0 || n.off+n.width/8 > len(s.body) {
		return false
	}
	var v uint64
	for i := n.width/8 - 1; i >= 0; i-- {
		v = v<<8 | uint64(s.body[n.off+i])
	}
	return v == n.val
}
