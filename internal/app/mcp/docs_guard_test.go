package mcp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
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

// A registered tool is listed on the in-app MCP page and in the agent-access
// guide. Both lists are written by hand, so a tool added without them ships
// undocumented and nothing else fails.
func TestEveryMCPToolIsDocumented(t *testing.T) {
	names := registeredToolNames(t)
	require.GreaterOrEqual(t, len(names), 20, "tool names were not found in the package source")

	page, err := os.ReadFile("../../../frontend/src/routes/Mcp.tsx")
	require.NoError(t, err)
	guide, err := os.ReadFile("../../../docs/agent-access.md")
	require.NoError(t, err)

	for _, name := range names {
		require.Truef(t, strings.Contains(string(page), `name: "`+name+`"`), "frontend/src/routes/Mcp.tsx does not list the MCP tool %s", name)
		require.Truef(t, strings.Contains(string(guide), "`"+name+"`"), "docs/agent-access.md does not describe the MCP tool %s", name)
	}
}
