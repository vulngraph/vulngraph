package yarasubset

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func matchNames(t *testing.T, rules, body string) []string {
	t.Helper()
	set, err := Parse(rules)
	require.NoError(t, err)
	var out []string
	for _, m := range set.Match([]byte(body)) {
		out = append(out, m.Rule)
	}
	return out
}

func TestMatch_Strings(t *testing.T) {
	tests := []struct {
		name, rule, body string
		want             bool
	}{
		{"text hit", `rule r { strings: $a = "evil" condition: $a }`, "an evil thing", true},
		{"text miss", `rule r { strings: $a = "evil" condition: $a }`, "benign", false},
		{"case sensitive", `rule r { strings: $a = "evil" condition: $a }`, "EVIL", false},
		{"nocase", `rule r { strings: $a = "evil" nocase condition: $a }`, "EVIL", true},
		{"wide only", `rule r { strings: $a = "ab" wide condition: $a }`, "a\x00b\x00", true},
		{"wide excludes ascii", `rule r { strings: $a = "ab" wide condition: $a }`, "ab", false},
		{"wide ascii both", `rule r { strings: $a = "ab" wide ascii condition: $a }`, "ab", true},
		{"fullword hit", `rule r { strings: $a = "cmd" fullword condition: $a }`, "run cmd now", true},
		{"fullword miss", `rule r { strings: $a = "cmd" fullword condition: $a }`, "cmdline", false},
		{"fullword later occurrence", `rule r { strings: $a = "cmd" fullword condition: $a }`, "cmdline cmd", true},
		{"hex", `rule r { strings: $a = { 4D 5A 90 } condition: $a }`, "xx\x4d\x5a\x90", true},
		{"hex wildcard", `rule r { strings: $a = { 4D ?? 90 } condition: $a }`, "\x4d\x01\x90", true},
		{"hex miss", `rule r { strings: $a = { 4D ?? 90 } condition: $a }`, "\x4d\x01\x91", false},
		{"regex", `rule r { strings: $a = /ev[a-z]l+/ condition: $a }`, "an evil", true},
		{"regex i", `rule r { strings: $a = /evil/i condition: $a }`, "EVIL", true},
		{"hex escape", `rule r { strings: $a = "\x41\x42" condition: $a }`, "AB", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			set, err := Parse(tc.rule)
			require.NoError(t, err)
			assert.Equal(t, tc.want, len(set.Match([]byte(tc.body))) == 1)
		})
	}
}

func TestMatch_Conditions(t *testing.T) {
	strs := `strings: $a = "one" $b = "two" $c = "three" `
	tests := []struct {
		name, cond, body string
		want             bool
	}{
		{"any", "any of them", "two", true},
		{"any none", "any of them", "four", false},
		{"all", "all of them", "one two three", true},
		{"all short", "all of them", "one two", false},
		{"two of", "2 of them", "one three", true},
		{"two of short", "2 of them", "one", false},
		{"and", "$a and $b", "one two", true},
		{"or", "$a or $b", "two", true},
		{"not", "$a and not $b", "one", true},
		{"not hit", "$a and not $b", "one two", false},
		{"parens", "($a or $b) and $c", "two three", true},
		{"precedence", "$a or $b and $c", "one", true},
		{"filesize lt", "any of them and filesize < 10", "one", true},
		{"filesize KB", "any of them and filesize < 1KB", "one", true},
		{"filesize gt", "any of them and filesize > 10", "one", false},
		{"uint16", "uint16(0) == 0x5a4d", "MZ", true},
		{"uint16 miss", "uint16(0) == 0x5a4d", "ZM", false},
		{"uint32 off", "uint32(1) == 0x04030201", "\x00\x01\x02\x03\x04", true},
		{"uint short file", "uint32(10) == 1", "x", false},
		{"true", "true", "", true},
		{"false", "false", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			set, err := Parse("rule r { " + strs + "condition: " + tc.cond + " }")
			require.NoError(t, err)
			assert.Equal(t, tc.want, len(set.Match([]byte(tc.body))) == 1)
		})
	}
}

func TestParse_MetaAndComments(t *testing.T) {
	set, err := Parse(`
// a comment
/* block */
rule dropper {
  meta:
    description = "drops a payload"
    score = 80
    author = "x"
  strings:
    $a = "payload"
  condition:
    $a
}
rule other { condition: false }`)
	require.NoError(t, err)
	assert.Equal(t, 2, set.Len())
	got := set.Match([]byte("payload"))
	require.Len(t, got, 1)
	assert.Equal(t, "dropper", got[0].Rule)
	assert.Equal(t, "drops a payload", got[0].Description)
}

func TestParse_UnsupportedIsRejectedNotIgnored(t *testing.T) {
	tests := map[string]string{
		"import":       `import "pe" rule r { condition: true }`,
		"private":      `private rule r { condition: true }`,
		"tags":         `rule r : tag { condition: true }`,
		"xor":          `rule r { strings: $a = "x" xor condition: $a }`,
		"hex jump":     `rule r { strings: $a = { 4D [2-4] 90 } condition: $a }`,
		"hex alt":      `rule r { strings: $a = { (4D | 5A) } condition: $a }`,
		"count":        `rule r { strings: $a = "x" condition: #a > 2 }`,
		"at":           `rule r { strings: $a = "x" condition: $a at 0 }`,
		"for":          `rule r { strings: $a = "x" condition: for any i in (1..3) : ($a) }`,
		"of set":       `rule r { strings: $a = "x" condition: 1 of ($a) }`,
		"module field": `rule r { condition: pe.is_dll }`,
	}
	for name, src := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(src)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrUnsupported), err.Error())
		})
	}
}

func TestParse_Malformed(t *testing.T) {
	tests := map[string]string{
		"no condition":     `rule r { strings: $a = "x" }`,
		"unknown string":   `rule r { condition: $z }`,
		"duplicate string": `rule r { strings: $a = "x" $a = "y" condition: $a }`,
		"duplicate rule":   `rule r { condition: true } rule r { condition: true }`,
		"unterminated":     `rule r { strings: $a = "x condition: $a }`,
		"bad regex":        `rule r { strings: $a = /(/ condition: $a }`,
		"too many of":      `rule r { strings: $a = "x" condition: 2 of them }`,
		"empty string":     `rule r { strings: $a = "" condition: $a }`,
		"nibble hex":       `rule r { strings: $a = { 4? } condition: $a }`,
		"garbage":          `hello`,
		"nocase hex":       `rule r { strings: $a = { 41 } nocase condition: $a }`,
	}
	for name, src := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(src)
			require.Error(t, err)
		})
	}
}

func TestParse_ErrorNamesTheLine(t *testing.T) {
	_, err := Parse("rule a { condition: true }\n\nrule b {\n strings: $a = { 4D [1] }\n condition: $a }")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "line 4")
}

func TestParse_Caps(t *testing.T) {
	_, err := Parse(strings.Repeat(" ", MaxRuleBytes+1))
	require.Error(t, err)

	var b strings.Builder
	for i := 0; i <= MaxRules; i++ {
		b.WriteString("rule r")
		b.WriteString(strings.Repeat("a", 1))
		b.WriteString(itoa(i))
		b.WriteString(" { condition: false }\n")
	}
	_, err = Parse(b.String())
	require.Error(t, err)
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var d []byte
	for ; i > 0; i /= 10 {
		d = append([]byte{byte('0' + i%10)}, d...)
	}
	return string(d)
}

func TestNilRuleSet(t *testing.T) {
	var s *RuleSet
	assert.Equal(t, 0, s.Len())
	assert.Nil(t, s.Match([]byte("x")))
}

func TestMatch_ManyRulesShareNothing(t *testing.T) {
	got := matchNames(t, `rule a { strings: $x = "foo" condition: $x }
rule b { strings: $x = "bar" condition: $x }`, "bar")
	assert.Equal(t, []string{"b"}, got)
}

func FuzzParseAndMatch(f *testing.F) {
	f.Add(`rule r { strings: $a = "x" condition: $a }`, "x")
	f.Add(`rule r { strings: $a = { 41 ?? 42 } condition: any of them }`, "A?B")
	f.Fuzz(func(t *testing.T, src, body string) {
		set, err := Parse(src)
		if err != nil {
			return
		}
		_ = set.Match([]byte(body))
	})
}
