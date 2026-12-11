package iac

import (
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Input that would overflow the parser's stack is left out before parsing:
// deep parens, brackets, braces, interpolations, blocks and unary runs.
func TestPreflight_NestingCap(t *testing.T) {
	n := maxNesting + 1
	deep := map[string]string{
		"parens.tf":   "a = " + strings.Repeat("(", n) + "1" + strings.Repeat(")", n),
		"brackets.tf": "a = " + strings.Repeat("[", n) + "1" + strings.Repeat("]", n),
		"objs.tf":     "a = " + strings.Repeat("{a=", n) + "1" + strings.Repeat("}", n),
		"tmpl.tf":     "a = " + strings.Repeat(`"${`, n) + "1" + strings.Repeat(`}"`, n),
		"blocks.tf":   strings.Repeat("a {\n", n) + strings.Repeat("}\n", n),
		"minus.tf":    "a = " + strings.Repeat("- ", n) + "1",
		"not.tf":      "a = " + strings.Repeat("!", n) + "true",
	}
	deep["ok.tf"] = "a = " + strings.Repeat("(", maxNesting-1) + "1" + strings.Repeat(")", maxNesting-1)
	kept, gaps := Preflight(deep)
	require.Equal(t, []string{"ok.tf"}, keys(kept))
	require.Len(t, gaps, len(deep)-1)
}

// A repository's Terraform is capped in all; files past the cap, in name
// order, are left out.
func TestPreflight_TotalByteCap(t *testing.T) {
	big := strings.Repeat("#", maxRepoTerraformBytes/2)
	kept, gaps := Preflight(map[string]string{"a.tf": big, "b.tf": big, "c.tf": "x"})
	require.Equal(t, []string{"a.tf", "b.tf"}, keys(kept))
	require.Contains(t, gaps, "c.tf")
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// The nesting scan reads the lexical structure: brackets in strings, comments
// and heredocs do not count, closers there do not hide real depth, and the
// operator chains the parser recurses into (conditionals, binary and unary
// operators) count per expression.
func TestNestingDepth_LexicalStructure(t *testing.T) {
	n := maxNesting + 1
	for name, tc := range map[string]struct {
		src  string
		over bool
	}{
		"closers in strings":      {"a = " + strings.Repeat(`[")", `, n) + "1" + strings.Repeat("]", n), true},
		"closers in comments":     {"a = " + strings.Repeat("[ # )\n", n) + "1" + strings.Repeat("]", n), true},
		"ternary chain":           {"a = " + strings.Repeat("x ? 1 : ", n) + "2", true},
		"binary chain":            {"a = " + strings.Repeat("1 + ", n) + "1", true},
		"interpolation in string": {"a = \"" + strings.Repeat("${", n) + "1" + strings.Repeat("}", n) + "\"", true},
		"nested if directives":    {"a = \"" + strings.Repeat("%{if true}", n) + "x" + strings.Repeat("%{endif}", n) + "\"", true},
		"splat chain":             {"a = x" + strings.Repeat("[*]", n), true},
		"splats in a list":        {"a = [" + strings.Repeat("x[*].y, ", 1000) + "]", false},
		"attribute splat chain":   {"a = x" + strings.Repeat(".*", n), true},
		"sequential directives":   {"a = \"" + strings.Repeat("%{if true}x%{endif}", 1000) + "\"", false},
		"dash separator comment":  {"# " + strings.Repeat("-", 300) + "\nresource \"a\" \"b\" {}\n", false},
		"parens in a heredoc":     {"x = <<EOF\n" + strings.Repeat("(", 300) + "\nEOF\ny = 1\n", false},
		"parens in a string":      {"x = \"" + strings.Repeat("(", 300) + "\"\n", false},
		"many attributes":         {strings.Repeat("a = b == c && d != e\n", 1000), false},
		"long list":               {"a = [" + strings.Repeat("\"x-y\", ", 2000) + "]", false},
	} {
		require.Equal(t, tc.over, nestingDepth(tc.src) > maxNesting, "%s: depth %d", name, nestingDepth(tc.src))
	}
}
