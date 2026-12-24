package mcp

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// toolLit is one tool{...} literal in the package's non-test source.
type toolLit struct {
	name        string
	annotations string // the identifier its Annotations field names; "" when absent or not an identifier
	gated       bool   // its handler refuses a caller below a role (roleGated)
	pos         string
}

// toolLiterals reads every tool{...} literal in the package's non-test
// source, resolving package-level string constants. It reads source rather
// than building a handler so that a tool behind any optional With...
// registration is found without wiring a fake for it.
func toolLiterals(t *testing.T) []toolLit {
	t.Helper()
	fset := token.NewFileSet()
	files := parseDir(t, fset, ".")
	gatedCalls := agentworkGatedMethods(t)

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

	out := make([]toolLit, 0, len(lits))
	for _, lit := range lits {
		tl := toolLit{pos: fset.Position(lit.Pos()).String(), gated: roleGated(lit, gatedCalls)}
		for _, el := range lit.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			switch kv.Key.(*ast.Ident).Name {
			case "Name":
				switch v := kv.Value.(type) {
				case *ast.BasicLit:
					name, err := strconv.Unquote(v.Value)
					require.NoError(t, err)
					tl.name = name
				case *ast.Ident:
					name, ok := consts[v.Name]
					require.Truef(t, ok, "tool name %s is not a string constant in this package", v.Name)
					tl.name = name
				default:
					require.Failf(t, "unreadable tool name", "tool name at %s is neither a literal nor a constant", fset.Position(kv.Pos()))
				}
			case "Annotations":
				if id, ok := kv.Value.(*ast.Ident); ok {
					tl.annotations = id.Name
				}
			}
		}
		out = append(out, tl)
	}
	return out
}

func parseDir(t *testing.T, fset *token.FileSet, dir string) []*ast.File {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var files []*ast.File
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, 0)
		require.NoError(t, err)
		files = append(files, f)
	}
	return files
}

// agentworkGatedMethods names the agentwork.Service methods that refuse an
// agent below the analyst or admin role: the agent-work tools are gated
// there, not in this package.
func agentworkGatedMethods(t *testing.T) map[string]bool {
	t.Helper()
	gated := map[string]bool{}
	for _, f := range parseDir(t, token.NewFileSet(), "../agentwork") {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 2 {
					return true
				}
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "agentCaller" {
					if role, ok := call.Args[1].(*ast.SelectorExpr); ok && role.Sel.Name != "RoleViewer" {
						gated[fn.Name.Name] = true
					}
				}
				return true
			})
		}
	}
	require.NotEmpty(t, gated, "no role-gated agentwork.Service method found: the derivation no longer reads the gate")
	return gated
}

// roleGated reports whether a tool's literal refuses a caller below a role:
// it checks auth.RoleAdmin itself, goes through liveGate (the live-cloud
// role), or calls an agentwork method that checks the role.
func roleGated(lit *ast.CompositeLit, agentworkGated map[string]bool) bool {
	gated := false
	ast.Inspect(lit, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok && x.Name == "auth" && n.Sel.Name == "RoleAdmin" {
				gated = true
			}
		case *ast.CallExpr:
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if !ok {
				break
			}
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == "h" && sel.Sel.Name == "liveGate" {
				gated = true
			}
			if x, ok := sel.X.(*ast.Ident); ok && (x.Name == "work" || x.Name == "proposer") && agentworkGated[sel.Sel.Name] {
				gated = true
			}
		}
		return !gated
	})
	return gated
}

// annotationClasses maps each class's identifier to its value.
var annotationClasses = map[string]toolAnnotations{
	"annRead":             annRead,
	"annLiveRead":         annLiveRead,
	"annWrite":            annWrite,
	"annDestructiveWrite": annDestructiveWrite,
	"annExternalWrite":    annExternalWrite,
	"annCloudChange":      annCloudChange,
}

// roleGatedReads are the tools gated on a role that only read. Every other
// role-gated tool is taken to write and may not say readOnlyHint.
var roleGatedReads = map[string]string{
	"get_note_gaps":               "aggregate counts of missing knowledge across the estate; admin only, changes nothing",
	"list_note_suggestions":       "reads the unconfirmed suggestions; admin only, changes nothing",
	"get_llm_usage":               "reads LLM spend; admin only, changes nothing",
	"get_resource_refresh_status": "reads the progress of a refresh an admin requested; changes nothing",
	"live_aws_describe":           "a live AWS describe call (audited); changes no cloud resource",
	"get_cloudtrail_events":       "a live CloudTrail lookup (audited); changes no cloud resource",
}

// TestEveryMCPToolDeclaresAnnotations keeps a client that reads a tool with
// no hints as a read from taking an admin write for one: every tool declares
// one annotation class, and a tool gated on a role is a write unless it is
// listed in roleGatedReads with the reason it only reads.
func TestEveryMCPToolDeclaresAnnotations(t *testing.T) {
	lits := toolLiterals(t)
	require.NotEmpty(t, lits)
	byName := map[string]toolLit{}
	var gatedWrites int
	for _, lit := range lits {
		byName[lit.name] = lit
		ann, ok := annotationClasses[lit.annotations]
		if !assert.Truef(t, ok, "%s (%s) declares no annotation class: set Annotations to one of annotations.go's classes", lit.name, lit.pos) {
			continue
		}
		if !lit.gated {
			continue
		}
		if _, reads := roleGatedReads[lit.name]; reads {
			continue
		}
		gatedWrites++
		assert.Falsef(t, ann.ReadOnlyHint, "%s (%s) is gated on a role, so it writes, but is annotated %s (readOnlyHint): "+
			"annotate it as a write, or list it in roleGatedReads with why it only reads", lit.name, lit.pos, lit.annotations)
	}
	require.NotZero(t, gatedWrites, "no role-gated write found: the gate derivation no longer reads the handlers")

	for name, why := range roleGatedReads {
		lit, ok := byName[name]
		require.Truef(t, ok, "roleGatedReads names %s, which is not a registered tool (%s)", name, why)
		require.Truef(t, lit.gated, "roleGatedReads names %s, which is not gated on a role: remove it", name)
		require.Truef(t, annotationClasses[lit.annotations].ReadOnlyHint, "roleGatedReads names %s, which is not annotated as a read", name)
	}
}

// TestToolsListSendsEveryAnnotation checks the wire: each listed tool carries
// all four hints, false ones included, since the spec's defaults for a missing
// hint are the opposite of a read's.
func TestToolsListSendsEveryAnnotation(t *testing.T) {
	resp := rpc(t, newHandler(), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	require.Nil(t, resp.Error)
	raw, err := json.Marshal(resp.Result)
	require.NoError(t, err)
	var list struct {
		Tools []struct {
			Name        string          `json:"name"`
			Annotations map[string]bool `json:"annotations"`
		} `json:"tools"`
	}
	require.NoError(t, json.Unmarshal(raw, &list))
	require.NotEmpty(t, list.Tools)
	names := make([]string, 0, len(list.Tools))
	for _, tl := range list.Tools {
		names = append(names, tl.Name)
		for _, hint := range []string{"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"} {
			_, ok := tl.Annotations[hint]
			require.Truef(t, ok, "%s is listed without %s", tl.Name, hint)
		}
	}
	sort.Strings(names)
	require.Contains(t, names, "suppress_finding")
	for _, tl := range list.Tools {
		if tl.Name == "suppress_finding" {
			require.False(t, tl.Annotations["readOnlyHint"])
			require.True(t, tl.Annotations["destructiveHint"])
		}
	}
}
