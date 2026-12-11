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
