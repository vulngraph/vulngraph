package mcp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// registeredToolNames reads the Name of every tool{...} literal in the
// package's non-test source, resolving package-level string constants. It
// reads source rather than building a handler so that a tool behind any
// optional With... registration is found without wiring a fake for it.
func registeredToolNames(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	var files []*ast.File
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, 0)
		require.NoError(t, err)
		files = append(files, f)
	}

	consts := map[string]string{}
	var lits []*ast.CompositeLit
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ValueSpec:
				for i, id := range n.Names {
					if lit, ok := valueAt(n.Values, i).(*ast.BasicLit); ok && lit.Kind == token.STRING {
						consts[id.Name], _ = strconv.Unquote(lit.Value)
					}
				}
			case *ast.CompositeLit:
				if id, ok := n.Type.(*ast.Ident); ok && id.Name == "tool" {
					lits = append(lits, n)
				}
			}
			return true
		})
	}

	var names []string
	for _, lit := range lits {
		for _, el := range lit.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok || kv.Key.(*ast.Ident).Name != "Name" {
				continue
			}
			switch v := kv.Value.(type) {
			case *ast.BasicLit:
				name, err := strconv.Unquote(v.Value)
				require.NoError(t, err)
				names = append(names, name)
			case *ast.Ident:
				name, ok := consts[v.Name]
				require.Truef(t, ok, "tool name %s is not a string constant in this package", v.Name)
				names = append(names, name)
			default:
				require.Failf(t, "unreadable tool name", "tool name at %s is neither a literal nor a constant", fset.Position(kv.Pos()))
			}
		}
	}
	sort.Strings(names)
	return names
}

func valueAt(values []ast.Expr, i int) ast.Expr {
	if i < len(values) {
		return values[i]
	}
	return nil
}

var (
	pageToolName = regexp.MustCompile(`name:\s*"([a-z0-9_]+)"`)
	guideTool    = regexp.MustCompile("^\\| `([a-z0-9_]+)` \\|")
)

// pageToolNames returns the name of every entry in the MCP_TOOLS list of the
// in-app MCP page.
func pageToolNames(t *testing.T, page string) []string {
	t.Helper()
	_, list, ok := strings.Cut(page, "const MCP_TOOLS = [")
	require.True(t, ok, "frontend/src/routes/Mcp.tsx has no MCP_TOOLS list")
	list, _, ok = strings.Cut(list, "\n];")
	require.True(t, ok, "the MCP_TOOLS list in frontend/src/routes/Mcp.tsx is not closed")
	var names []string
	for _, m := range pageToolName.FindAllStringSubmatch(list, -1) {
		names = append(names, m[1])
	}
	sort.Strings(names)
	return names
}

// guideToolNames returns the first-column tool of every row of the "MCP
// tools" table in the agent-access guide.
func guideToolNames(t *testing.T, guide string) []string {
	t.Helper()
	_, section, ok := strings.Cut(guide, "\n## MCP tools\n")
	require.True(t, ok, "docs/agent-access.md has no MCP tools section")
	section, _, _ = strings.Cut(section, "\n## ")
	var names []string
	for _, line := range strings.Split(section, "\n") {
		if m := guideTool.FindStringSubmatch(line); m != nil {
			names = append(names, m[1])
		}
	}
	sort.Strings(names)
	return names
}

// diffTools returns the registered names absent from listed, the listed names
// that are not registered, and the listed names that appear twice.
func diffTools(registered, listed []string) (missing, extra, repeated []string) {
	want := map[string]bool{}
	for _, n := range registered {
		want[n] = true
	}
	seen := map[string]bool{}
	for _, n := range listed {
		if !want[n] {
			extra = append(extra, n)
		}
		if seen[n] {
			repeated = append(repeated, n)
		}
		seen[n] = true
	}
	for _, n := range registered {
		if !seen[n] {
			missing = append(missing, n)
		}
	}
	return missing, extra, repeated
}

func requireSameTools(t *testing.T, where string, registered, listed []string) {
	t.Helper()
	missing, extra, repeated := diffTools(registered, listed)
	require.Emptyf(t, missing, "%s does not list the registered MCP tools %v", where, missing)
	require.Emptyf(t, extra, "%s lists MCP tools that are not registered: %v", where, extra)
	require.Emptyf(t, repeated, "%s lists an MCP tool more than once: %v", where, repeated)
}

// A registered tool is listed on the in-app MCP page and in the agent-access
// guide. Both lists are written by hand, so each is held to the registered set
// in both directions: a tool added without them ships undocumented, and a tool
// removed from the code leaves a stale entry that still promises it.
func TestEveryMCPToolIsDocumented(t *testing.T) {
	names := registeredToolNames(t)
	require.GreaterOrEqual(t, len(names), 20, "tool names were not found in the package source")

	page, err := os.ReadFile("../../../frontend/src/routes/Mcp.tsx")
	require.NoError(t, err)
	guide, err := os.ReadFile("../../../docs/agent-access.md")
	require.NoError(t, err)

	requireSameTools(t, "frontend/src/routes/Mcp.tsx", names, pageToolNames(t, string(page)))
	requireSameTools(t, "the MCP tools table in docs/agent-access.md", names, guideToolNames(t, string(guide)))
}

func TestDiffToolsReportsMissingExtraAndRepeated(t *testing.T) {
	registered := []string{"a", "b", "c"}
	missing, extra, repeated := diffTools(registered, []string{"a", "b"})
	require.Equal(t, []string{"c"}, missing)
	require.Empty(t, extra)
	require.Empty(t, repeated)

	missing, extra, repeated = diffTools(registered, []string{"a", "b", "c", "d"})
	require.Empty(t, missing)
	require.Equal(t, []string{"d"}, extra)
	require.Empty(t, repeated)

	_, _, repeated = diffTools(registered, []string{"a", "b", "c", "c"})
	require.Equal(t, []string{"c"}, repeated)

	missing, extra, repeated = diffTools(registered, []string{"c", "a", "b"})
	require.Empty(t, missing)
	require.Empty(t, extra)
	require.Empty(t, repeated)
}

func TestGuideToolNamesReadsOnlyTheMCPToolsTable(t *testing.T) {
	guide := "## Other\n\n| `not_a_tool` | x |\n\n## MCP tools\n\n| Tool | What |\n| --- | --- |\n| `one` | a `two` mention |\n| `three` | b |\n\n## After\n\n| `four` | y |\n"
	require.Equal(t, []string{"one", "three"}, guideToolNames(t, guide))
}
